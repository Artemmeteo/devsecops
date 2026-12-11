function element(tag, value) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = String(value);
  return node;
}

function executionResultKey(executionId, resultId) {
  return `${executionId}:${resultId}`;
}

export function findingRefKey(executionId, resultId, findingId) {
  return `${executionResultKey(executionId, resultId)}:${findingId}`;
}

function countsText(coverage) {
  return `Ожидалось: ${coverage.expected ?? "неизвестно"} · Проверено: ${coverage.checked} · `
    + `Пропущено: ${coverage.skipped} · Ошибок: ${coverage.failed}`;
}

function reasonList(reasons) {
  const list = element("ul");
  for (const [code, reason] of Object.entries(reasons)) {
    const samples = reason.sample_paths ?? [];
    const sampleText = samples.length ? ` (${samples.join(", ")})` : "";
    list.append(element("li", `${code}: ${reason.count}${sampleText}`));
  }
  return list;
}

function appendFileCoverage(section, coverageDetail) {
  const groups = element("div");
  for (const [language, coverage] of Object.entries(coverageDetail.languages)) {
    groups.append(element("h4", language), element("p", countsText(coverage)));
    if (Object.keys(coverage.reasons).length) groups.append(reasonList(coverage.reasons));
  }
  if (Object.keys(coverageDetail.policy_exclusions).length) {
    groups.append(element("h4", "Исключения политики"), reasonList(coverageDetail.policy_exclusions));
  }
  if (groups.childElementCount) {
    const details = element("details");
    details.append(element("summary", "Файловая детализация"), groups);
    section.append(details);
  }
}

function renderExecution(result, detail) {
  const section = element("article");
  section.className = "execution";
  section.append(
    element("h3", `${result.analyzer_key} · ${result.outcome}`),
    element("p", `Исполнение: ${result.execution_id}`),
    element("p", `Единица покрытия: ${result.coverage.unit}`),
    element("p", countsText(result.coverage)),
  );
  const reasons = new Set([result.reason_code, ...result.coverage.reason_codes].filter(Boolean));
  if (reasons.size) section.append(element("p", `Причины: ${[...reasons].join(", ")}`));
  if (result.coverage.limitations?.length) {
    section.append(element("p", `Ограничения: ${result.coverage.limitations.join(", ")}`));
  }
  if (detail) appendFileCoverage(section, detail);
  return section;
}

function locationText(location) {
  switch (location.kind) {
    case "file": {
      const { path, start_line: start, end_line: end } = location;
      if (start == null) return end == null ? path : `${path} (до строки ${end})`;
      return end == null || end === start ? `${path}:${start}` : `${path}:${start}–${end}`;
    }
    case "package":
      return `${location.name} @ ${location.version}${location.purl ? ` (${location.purl})` : ""}`;
    case "image":
      return location.layer_digest ? `Слой образа ${location.layer_digest}` : "Образ";
    default:
      return "Локация неизвестна";
  }
}

function renderFindings(report, index) {
  const table = element("table");
  const heading = table.createTHead().insertRow();
  for (const label of ["Анализатор", "Правило", "Severity", "Локация"]) {
    const cell = element("th", label);
    cell.scope = "col";
    heading.append(cell);
  }
  const body = table.createTBody();
  for (const result of report.results) {
    for (const finding of result.findings) {
      const row = body.insertRow();
      const key = findingRefKey(result.execution_id, result.result_id, finding.finding_id);
      row.id = `scan-finding-${report.run_id}-${body.rows.length}`;
      row.tabIndex = -1;
      row.dataset.findingRef = key;
      index.set(key, { row, label: `${result.analyzer_key} · ${finding.rule_id}` });
      for (const value of [result.analyzer_key, finding.rule_id, finding.severity, locationText(finding.location)]) {
        row.append(element("td", value));
      }
    }
  }
  if (!body.rows.length) return element("p", "Отчёт не содержит находок.");
  const wrapper = element("div");
  wrapper.className = "findings-table";
  wrapper.tabIndex = 0;
  wrapper.setAttribute("role", "region");
  wrapper.setAttribute("aria-label", "Таблица находок");
  wrapper.append(table);
  return wrapper;
}

export function renderRunCoverage(coverageRoot, report, coverage = null) {
  const byResult = new Map((coverage?.results ?? []).map((entry) => [
    executionResultKey(entry.execution_id, entry.result_id), entry.coverage_detail,
  ]));
  const summary = document.createDocumentFragment();
  summary.append(element("p", `Исход анализа: ${report.outcome}`));
  if (report.omissions.length) {
    const omissions = element("ul");
    for (const omission of report.omissions) {
      omissions.append(element("li",
        `${omission.step_key} (${omission.target_kind}, ${omission.requirement}): ${omission.reason_code}`));
    }
    summary.append(element("h3", "Пропуски планирования"), omissions);
  }
  for (const result of report.results) {
    const key = executionResultKey(result.execution_id, result.result_id);
    summary.append(renderExecution(result, byResult.get(key) ?? result.coverage_detail));
  }
  coverageRoot.replaceChildren(summary);
}

export function renderRunReport(coverageRoot, findingsRoot, report) {
  const index = new Map();
  const findings = renderFindings(report, index);
  renderRunCoverage(coverageRoot, report);
  findingsRoot.replaceChildren(findings);
  return index;
}
