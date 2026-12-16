import { findingRefKey } from "./report.js";

const REASON_LABELS = new Map([
  ["source_coordinates_missing", "В отчёте не указаны номера строк."],
  ["source_file_unavailable", "Файл недоступен в снимке."],
  ["source_file_too_large", "Файл превышает лимит размера."],
  ["source_not_text", "Файл не является текстом в UTF-8."],
  ["source_range_out_of_bounds", "Указанные строки выходят за пределы файла."],
  ["source_context_empty", "В указанных строках нет текста для проверки."],
  ["source_context_too_large", "Указанные строки превышают лимит размера фрагмента."],
  ["review_role_input_too_large", "Данные находки не помещаются в один запрос."],
  ["review_request_budget_exhausted", "Исчерпан лимит запросов модели."],
  ["review_token_budget_exhausted", "Исчерпан лимит токенов."],
  ["review_deadline_exhausted", "Истекло время, отведённое на ревью."],
]);

function element(tag, value) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  return node;
}

function findingLinks(refs, findingIndex) {
  const list = element("ul");
  for (const ref of refs) {
    const key = findingRefKey(ref.execution_id, ref.result_id, ref.finding_id);
    const finding = findingIndex.get(key);
    const item = element("li");
    if (finding?.row.isConnected) {
      const link = element("a", finding.label);
      link.href = `#${finding.row.id}`;
      item.append(link);
    } else {
      item.textContent = "Находка недоступна";
    }
    list.append(item);
  }
  return list;
}

function verdictEntry(title, detail, refs, findingIndex) {
  const section = element("article");
  section.className = "review-entry";
  section.append(element("h4", title), element("p", detail), findingLinks(refs, findingIndex));
  return section;
}

function renderAssessments(content, result, findingIndex) {
  if (result.batches.length) content.append(element("h3", "Вердикты по находкам"));
  for (const batch of result.batches) {
    for (const item of batch.assessments) {
      if (item.status === "assessed") {
        content.append(verdictEntry(item.verdict, item.rationale, [item.finding_ref], findingIndex));
      } else {
        const title = item.status === "insufficient_context"
          ? "Недостаточно свидетельств" : "Не обработано";
        const reason = REASON_LABELS.get(item.reason) ?? "Причина неизвестна.";
        content.append(verdictEntry(title, reason, [item.finding_ref], findingIndex));
      }
    }
  }
}

function renderRecommendationGaps(content, gaps, findingIndex) {
  if (!gaps.length) return;
  content.append(element("h3", "Проверенные находки без рекомендации"));
  for (const gap of gaps) {
    const section = element("article");
    section.className = "review-entry";
    section.append(
      element("p", REASON_LABELS.get(gap.reason) ?? "Причина неизвестна."),
      findingLinks([gap.finding_ref], findingIndex),
    );
    content.append(section);
  }
}

export function renderReviewResult(root, result, findingIndex) {
  const content = document.createDocumentFragment();
  content.append(element("p", `Групп за пределами бюджета: ${result.over_budget_groups.length}`));

  if (!result.recommendations.length) content.append(element("p", "Рекомендаций нет."));
  for (const recommendation of result.recommendations) {
    const section = element("article");
    section.className = "review-entry";
    section.append(
      element("h3", `Приоритет: ${recommendation.priority}`),
      element("p", recommendation.action),
      element("p", recommendation.rationale),
      findingLinks(recommendation.finding_refs, findingIndex),
    );
    content.append(section);
  }

  if (result.schema_version === 2) {
    renderRecommendationGaps(content, result.recommendation_gaps, findingIndex);
    renderAssessments(content, result, findingIndex);
  } else {
    if (result.verdicts.length) content.append(element("h3", "Вердикты по находкам"));
    for (const verdict of result.verdicts) {
      content.append(
        verdictEntry(verdict.verdict, verdict.rationale, verdict.finding_refs, findingIndex),
      );
    }
  }
  root.replaceChildren(content);
}
