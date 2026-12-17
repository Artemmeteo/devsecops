import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from project_review.infrastructure.agents.settings import ProviderName
from pydantic import SecretStr, ValidationError

from agenticsec.bootstrap import project_review as bootstrap
from agenticsec.bootstrap.project_review_settings import ReviewWorkerEnv
from agenticsec.config import ProjectReviewSettings, RabbitSettings, Settings
from tests.fakes import DATABASE_DSN

WORKER_JSON = json.dumps(
    {
        "providers": {
            "openrouter": {
                "evidence": {
                    "model_id": "vendor/reader",
                    "prompt_version": 3,
                    "allowed_endpoints": ["reader-host"],
                },
                "recommendations": {
                    "model_id": "vendor/writer",
                    "prompt_version": 2,
                    "allowed_endpoints": ["writer-host"],
                },
            },
            "education_gateway": {
                "evidence": {"model_id": "bonsai2-27b", "prompt_version": 3},
                "recommendations": {"model_id": "bonsai2-27b", "prompt_version": 2},
            },
        }
    }
)


@pytest.fixture(autouse=True)
def isolated_worker_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for key in ("OPENROUTER_API_KEY", "EDUCATION_GATEWAY_API_KEY"):
        monkeypatch.delenv(key, raising=False)


def test_worker_reads_dotenv_and_prioritizes_process_environment(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text(
        "UNRELATED=другое\n"
        "AGENTICSEC_REVIEW_PROVIDER=openrouter\n"
        f"AGENTICSEC_PROJECT_REVIEW_WORKER='{WORKER_JSON}'\n"
        "OPENROUTER_API_KEY=synthetic-router\n"
        "EDUCATION_GATEWAY_API_KEY=synthetic-file\n",
        encoding="utf-8",
    )
    env = ReviewWorkerEnv(_env_file=path)
    assert env.provider == "openrouter"
    assert env.worker_json == WORKER_JSON
    assert env.selected_key == SecretStr("synthetic-router")
    assert "synthetic" not in repr(env)
    assert "OPENROUTER_API_KEY" not in os.environ
    assert "AGENTICSEC_PROJECT_REVIEW_WORKER" not in os.environ

    monkeypatch.setenv("AGENTICSEC_REVIEW_PROVIDER", "education_gateway")
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", " synthetic-process ")
    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW_WORKER", "{}")
    env = ReviewWorkerEnv(_env_file=path)
    assert env.provider == "education_gateway"
    assert env.selected_key == SecretStr("synthetic-process")
    assert env.worker_json == "{}"
    assert ReviewWorkerEnv(_env_file=None).openrouter_api_key is None


@pytest.mark.parametrize("provider", ["", "synthetic-unknown"])
def test_invalid_provider_hides_environment_inputs(monkeypatch, provider):
    monkeypatch.setenv("AGENTICSEC_REVIEW_PROVIDER", provider)
    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW_WORKER", WORKER_JSON)
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    with pytest.raises(ValidationError, match="AGENTICSEC_REVIEW_PROVIDER") as error:
        ReviewWorkerEnv(_env_file=None)
    assert "synthetic" not in str(error.value)
    assert "input_value" not in str(error.value)


@pytest.fixture
def worker_args(tmp_path):
    settings = Settings(
        database_dsn=DATABASE_DSN,
        project_review=ProjectReviewSettings(),
        snapshot_root=tmp_path,
        _env_file=None,
    )
    rabbit = RabbitSettings(url="amqp://localhost/", _env_file=None)
    return settings, rabbit, asyncio.Event()


@pytest.mark.parametrize("provider", ["openrouter", "education_gateway"])
@pytest.mark.parametrize("missing", [None, "", "   "])
async def test_worker_stops_before_opening_models_without_selected_key(
    monkeypatch, worker_args, provider, missing
):
    pytest.importorskip("pydantic_ai", reason="requires project-review-llm")
    from project_review.infrastructure.agents import providers

    monkeypatch.setenv("AGENTICSEC_PROJECT_REVIEW_WORKER", WORKER_JSON)
    monkeypatch.setenv("AGENTICSEC_REVIEW_PROVIDER", provider)
    other = "education_gateway" if provider == "openrouter" else "openrouter"
    monkeypatch.setenv(f"{other.upper()}_API_KEY", "synthetic-other")
    if missing is not None:
        monkeypatch.setenv(f"{provider.upper()}_API_KEY", missing)
    open_models = Mock()
    monkeypatch.setattr(providers, "open_review_models", open_models)
    with pytest.raises(ValueError, match=f"^{provider}_api_key_required$"):
        await bootstrap.run_llm_worker(*worker_args)
    open_models.assert_not_called()


@pytest.mark.parametrize("provider", ["openrouter", "education_gateway"])
async def test_worker_uses_one_dotenv_profile_and_key(
    tmp_path, monkeypatch, worker_args, provider: ProviderName
):
    models = pytest.importorskip("pydantic_ai.models.test", reason="requires project-review-llm")
    from project_review.infrastructure.agents import providers

    other = "education_gateway" if provider == "openrouter" else "openrouter"
    selector = "" if provider == "openrouter" else f"AGENTICSEC_REVIEW_PROVIDER={provider}\n"
    (tmp_path / ".env").write_text(
        f"{selector}AGENTICSEC_PROJECT_REVIEW_WORKER='{WORKER_JSON}'\n"
        f"{provider.upper()}_API_KEY=synthetic-selected\n"
        f"{other.upper()}_API_KEY=неиспользуемый\n",
        encoding="utf-8",
    )

    @asynccontextmanager
    async def open_models(config, *, api_keys):
        assert config.evidence.provider == config.recommendations.provider == provider
        assert api_keys == {provider: SecretStr("synthetic-selected")}
        yield SimpleNamespace(evidence=models.TestModel(), recommendations=models.TestModel())

    run_worker = AsyncMock()
    monkeypatch.setattr(providers, "open_review_models", open_models)
    monkeypatch.setattr(bootstrap, "run_worker", run_worker)
    await bootstrap.run_llm_worker(*worker_args)

    run_worker.assert_awaited_once()
    assert run_worker.await_args.args == worker_args
    workflow = run_worker.await_args.kwargs["workflow"]
    assert workflow._max_groups == 20
    assert workflow._verifier_tokens == workflow._writer_tokens == 4096
    assert f"{provider.upper()}_API_KEY" not in os.environ
