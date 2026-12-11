import { findingRefKey } from "./report.js";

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

  if (result.verdicts.length) content.append(element("h3", "Вердикты по находкам"));
  for (const verdict of result.verdicts) {
    const section = element("article");
    section.className = "review-entry";
    section.append(
      element("h4", verdict.verdict),
      element("p", verdict.rationale),
      findingLinks(verdict.finding_refs, findingIndex),
    );
    content.append(section);
  }
  root.replaceChildren(content);
}
