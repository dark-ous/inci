"use strict";
// Logs, diagnoses and rules are untrusted text. Everything on the page is built with el(), which
// only ever makes text nodes of them, and links must be https.

const $ = (id) => document.getElementById(id);
const PAGE = 100;
const STATES = {
  new: ["busy", "new", "waiting for an investigation"],
  ready: ["busy", "ready", "the alert is about to be sent"],
  sent: ["good", "sent", "the alert was sent"],
  unsent: ["bad", "unsent", "no channel took the alert"],
  ignored: ["", "ignored", "one of your rules says not to report this"],
  grouped: ["", "grouped", "reported together with another incident"],
};

let limit = PAGE;
let busy = false;
let again = false;
const drawn = {};

function el(tag, options, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(options || {})) node.setAttribute(name, value);
  node.append(...children.flat().filter((child) => child !== null && child !== undefined));
  return node;
}

function link(url) {
  if (!/^https:\/\//.test(url || "")) return null;
  return el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, url);
}

const number = (value) => Number(value).toLocaleString("en-US");
const compact = (value) =>
  value < 10000
    ? number(value)
    : new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(value);
const dollars = (value) => "$" + (value >= 1 ? value.toFixed(2) : value.toFixed(4));
const plural = (count, one, many = one + "s") => `${number(count)} ${count === 1 ? one : many}`;
const time = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ");

function price(usage) {
  if (usage.requests && usage.unpriced === usage.requests) return "unpriced";
  return dollars(usage.cost);
}

function table(columns, rows) {
  // A column is a name, or [name, "number"].
  const kind = (index) => (Array.isArray(columns[index]) ? { class: columns[index][1] } : {});
  const head = columns.map((name, i) =>
    el("th", { scope: "col", ...kind(i) }, Array.isArray(name) ? name[0] : name));
  const body = rows.map((row) => el("tr", {}, row.map((cell, i) => el("td", kind(i), cell))));
  return el("table", {}, el("thead", {}, el("tr", {}, head)), el("tbody", {}, body));
}

// Summary

function tile(label, value, ...notes) {
  return el("div", { class: "tile" }, el("div", { class: "quiet" }, label),
    el("div", { class: "value" }, value), notes.map((note) =>
      typeof note === "string" ? el("div", { class: "quiet" }, note) : note));
}

function meter(spent, cap) {
  const share = Math.min(spent / cap, 1);
  const fill = el("div");
  fill.style.width = `${share * 100}%`;
  const level = share >= 1 ? " full" : share >= 0.8 ? " near" : "";
  return el("div", { class: `meter${level}`, role: "meter", "aria-label": "Daily cost limit used",
    "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": Math.round(share * 100) }, fill);
}

function drawSummary(data) {
  const { incidents, accuracy, usage, cap } = data;
  const { today, all_time: total } = usage;
  const tokens = (used) => used.input_tokens + used.cache_creation_tokens + used.cache_read_tokens;
  const unpriced = (used) =>
    used.unpriced ? `${plural(used.unpriced, "request")} without a known price` : null;
  const spending = [];
  if (cap.limit) {
    spending.push(meter(cap.spent, cap.limit), cap.reached
      ? `⚠ Limit of ${dollars(cap.limit)} reached. No diagnoses until ${time(cap.resets_at)} UTC`
      : `of the ${dollars(cap.limit)} daily limit`);
  } else {
    spending.push("no daily limit set");
  }
  const present = (list) => list.filter(Boolean);
  $("tiles").replaceChildren(
    tile("Incidents", compact(incidents.total), `errors seen ${plural(incidents.seen, "time")}`),
    tile("Diagnoses that were right",
      accuracy.reviewed ? `${Math.round((100 * accuracy.right) / accuracy.reviewed)}%` : "–",
      `${number(accuracy.right)} of ${number(accuracy.reviewed)} reviewed, ` +
        `${plural(accuracy.diagnoses, "diagnosis", "diagnoses")} in total`),
    tile("Cost today (UTC)", price(today), ...present([...spending, unpriced(today)])),
    tile("Tokens today", compact(tokens(today) + today.output_tokens),
      `${compact(tokens(today))} in, ${compact(today.output_tokens)} out`),
    tile("Cost in total", price(total), ...present([
      `${compact(tokens(total))} tokens in, ${compact(total.output_tokens)} out`,
      unpriced(total)])),
  );

  const sources = document.forms.filters.elements.source;
  const chosen = sources.value;
  const names = new Set(data.sources);
  if (chosen) names.add(chosen);
  sources.replaceChildren(el("option", { value: "" }, "all"),
    ...[...names].map((name) => el("option", { value: name }, name)));
  sources.value = chosen;

  const card = (title, content) =>
    el("section", { class: "card" }, el("h2", {}, title), el("div", { class: "scroll" }, content));
  const score = (row) => [row.name, number(row.diagnoses), number(row.reviewed),
    row.reviewed ? `${Math.round((100 * row.right) / row.reviewed)}%` : "–"];
  const scores = [["Diagnoses", "number"], ["Reviewed", "number"], ["Right", "number"]];
  const cards = [];
  if (accuracy.diagnoses) {
    cards.push(card("Accuracy by confidence",
      table(["Confidence", ...scores], accuracy.by_confidence.map(score))));
    cards.push(card("Accuracy by model", table(["Model", ...scores], accuracy.by_model.map(score))));
  }
  if (usage.models.length) {
    cards.push(card("Cost by model", table(
      ["Work", "Model", ["Requests", "number"], ["Cost", "number"]],
      usage.models.map((row) => [row.kind, row.model, number(row.requests), price(row)]))));
  }
  if (data.noisiest_errors.length) {
    cards.push(card("Noisiest errors", table(
      ["Error", ["Seen", "number"], ["Incidents", "number"]],
      data.noisiest_errors.map((row) => [row.signature, number(row.seen), number(row.incidents)]))));
  }
  if (data.ignored_rules.length) {
    cards.push(card("Ignored because of your rules", table(["Rule", ["Incidents", "number"]],
      data.ignored_rules.map((row) => [row.rule, number(row.count)]))));
  }
  $("extras").replaceChildren(...cards);
}

// Timeline

function niceTop(value) {
  const step = 10 ** Math.floor(Math.log10(Math.max(value, 1)));
  return [1, 2, 4, 6, 8, 10].map((factor) => factor * step).find((top) => top >= value);
}

function drawTimeline({ bucket_seconds: size, buckets }) {
  const unit = size === 3600 ? "hour" : size === 86400 ? "day"
    : size < 86400 ? `${size / 3600} hours` : `${size / 86400} days`;
  $("timeline-title").textContent = `New incidents per ${unit}`;
  const stamp = (seconds) => (size < 86400 ? time(seconds) : time(seconds).slice(0, 10));
  const top = Math.max(niceTop(Math.max(...buckets.map((bucket) => bucket.count))), 2);
  const bars = buckets.map((bucket) => {
    const bar = el("div", { class: "bar" });
    if (bucket.count) {
      const fill = el("div");
      fill.style.height = `${(100 * bucket.count) / top}%`;
      bar.append(fill);
    }
    return bar;
  });
  const plot = el("div", { class: "bars", tabindex: 0, role: "group",
    "aria-label": "New incidents over time. Use the arrow keys, or the table below." }, bars);

  let current = -1;
  const show = (index) => {
    bars[current]?.classList.remove("on");
    current = index;
    const tip = $("tip");
    tip.hidden = index < 0;
    if (index < 0) return;
    bars[index].classList.add("on");
    tip.replaceChildren(el("strong", {}, plural(buckets[index].count, "incident")),
      `${stamp(buckets[index].start)} UTC`);
    const place = bars[index].getBoundingClientRect();
    const left = place.left + place.width / 2 - tip.offsetWidth / 2;
    tip.style.left = `${Math.max(8, Math.min(left, innerWidth - tip.offsetWidth - 8))}px`;
    tip.style.top = `${Math.max(8, place.top - tip.offsetHeight - 6)}px`;
  };
  bars.forEach((bar, index) => bar.addEventListener("pointerenter", () => show(index)));
  plot.addEventListener("pointerleave", () => show(-1));
  plot.addEventListener("blur", () => show(-1));
  plot.addEventListener("focus", () => plot.matches(":focus-visible") && show(bars.length - 1));
  plot.addEventListener("keydown", (event) => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!step) return;
    event.preventDefault();
    show(Math.min(Math.max((current < 0 ? bars.length : current) + step, 0), bars.length - 1));
  });

  show(-1);
  $("timeline").replaceChildren(el("div", { class: "plot" },
    el("div", { class: "ticks" }, [top, top / 2, 0].map((value) => el("span", {}, number(value)))),
    plot,
    el("div", { class: "axis" }, el("span", {}, `${stamp(buckets[0].start)} UTC`),
      el("span", {}, "now"))));
  $("timeline-table").replaceChildren(table(["Start (UTC)", ["New incidents", "number"]],
    buckets.map((bucket) => [stamp(bucket.start), number(bucket.count)])));
}

// Incidents

function badge(name) {
  const [tone, label, title] = STATES[name] || ["", name, ""];
  return el("span", { class: `dot ${tone}`, title }, label);
}

const selected = () => Number((location.hash.match(/^#incident-(\d+)$/) || [])[1] || 0);

function drawIncidents(data) {
  const more = data.complete ? "" : ", among the newest matches";
  $("count").textContent = plural(data.matched, "incident") + more;
  $("more").hidden = data.incidents.length >= data.matched || limit >= 500;
  if (!data.incidents.length) {
    const filters = [...new FormData(document.forms.filters)];
    const filtered = filters.some(([name, value]) => value && !(name === "range" && value === "all"));
    $("incidents").replaceChildren(el("p", { class: "empty" }, filtered
      ? "No incidents match these filters."
      : "No incidents yet. They appear here once inci run finds an error."));
    return;
  }
  const rows = data.incidents.map((row) => [
    `#${row.id}`,
    [el("a", { href: `#incident-${row.id}` }, row.title),
      el("div", { class: "quiet" }, row.source, row.regression ? " · came back" : "",
        row.pull ? " · pull request" : "",
        row.verdict ? ` · ${row.verdict === "right" ? "✓" : "✗"} marked ${row.verdict}` : "")],
    badge(row.state),
    row.confidence || "–",
    `${number(row.count)}×`,
    time(row.last_seen),
  ]);
  const list = table(["", "Error", "State", "Confidence", ["Seen", "number"],
    ["Last seen (UTC)", "number"]], rows);
  list.querySelectorAll("tbody tr").forEach((tr, index) => {
    const id = data.incidents[index].id;
    tr.dataset.id = id;
    tr.children[1].className = "title";
    tr.addEventListener("click", () => { location.hash = `incident-${id}`; });
  });
  $("incidents").replaceChildren(list);
  markSelected();
}

function markSelected() {
  document.querySelectorAll("#incidents tbody tr").forEach((tr) => {
    tr.classList.toggle("on", Number(tr.dataset.id) === selected());
  });
}

function section(title, ...content) {
  const found = content.flat().filter(Boolean);
  return found.length ? [el("h3", {}, title), ...found] : [];
}

function drawDetail(data) {
  const paragraph = (text) => (text ? el("p", {}, text) : null);
  const facts = [
    ["State", badge(data.state)],
    ["Source", data.source],
    ["Seen", `${plural(data.count, "time")}, ${time(data.first_seen)} to ${time(data.last_seen)} UTC`],
    ["Before", data.regression
      ? `came back; ${plural(data.earlier, "earlier incident")}, last seen ${time(data.last_before)} UTC`
      : "first time"],
    ["Confidence", data.confidence],
    ["Category", (data.category || "").replaceAll("_", " ")],
    ["Reported with", data.lead ? el("a", { href: `#incident-${data.lead}` }, `#${data.lead}`) : null],
  ];
  const { input_tokens: input = 0, output_tokens: output = 0 } = data.tokens;
  const { cache_creation_tokens: written = 0, cache_read_tokens: read = 0 } = data.tokens;
  const work = data.model ? [
    ["Model", data.model],
    ["Steps", data.steps],
    ["Tokens", `${number(input)} in, ${number(written)} written to cache, ` +
      `${number(read)} read from cache, ${number(output)} out`],
    ["Cost", typeof data.cost === "number" ? dollars(data.cost) : "not known"],
  ] : [];
  const list = (pairs) => el("dl", {}, pairs.filter(([, value]) => value)
    .flatMap(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
  const close = el("button", { type: "button" }, "Close");
  close.addEventListener("click", () => { location.hash = ""; });
  const quotes = data.evidence.flatMap((item) =>
    [el("div", { class: "quiet" }, `✓ ${item.source || ""}`), el("blockquote", {}, item.quote || "")]);

  $("detail").replaceChildren(...[
    el("div", { class: "top" }, el("h2", {}, `#${data.id} ${data.title}`), close),
    ...section("Overview", list(facts)),
    ...section("No diagnosis", data.root_cause ? null : paragraph(data.reason)),
    ...section("Root cause", paragraph(data.root_cause)),
    ...section("Verified evidence", quotes),
    ...section("Suggested fix", paragraph(data.suggested_fix)),
    ...section("Open questions", paragraph(data.open_questions)),
    ...section("Draft pull request", link(data.pull),
      data.draft && data.draft !== "opened" ? paragraph(data.draft) : null,
      data.draft === "" ? paragraph("waiting") : null),
    ...section("Review", data.verdict ? paragraph(`Marked ${data.verdict}`) : null,
      paragraph(data.note)),
    ...section("Reported together with this", data.grouped.length
      ? el("ul", {}, data.grouped.map((item) => el("li", {}, item))) : null),
    ...section("Log", el("pre", { tabindex: 0 }, data.text)),
    ...section("Work", work.length ? list(work) : null),
  ]);
}

// Loading

async function load(path) {
  const response = await fetch(path);
  const data = await response.json();
  if (!response.ok) throw Object.assign(new Error(data.error), { status: response.status });
  return data;
}

function draw(name, data, how) {
  const text = JSON.stringify(data);
  if (drawn[name] === text) return; // keeps the scroll position and what is selected
  drawn[name] = text;
  how(data);
}

function openDetail(open) {
  $("split").classList.toggle("open", open);
  $("detail").hidden = !open;
  if (!open) delete drawn.detail;
}

async function drawSelected(id) {
  if (!id) return openDetail(false);
  let found;
  try {
    found = await load(`/api/incidents/${id}`);
  } catch (error) {
    if (error.status !== 404) throw error;
    if (id !== selected()) return;
    openDetail(true);
    delete drawn.detail;
    $("detail").replaceChildren(el("p", {}, `There is no incident ${id}.`));
    return;
  }
  if (id !== selected()) return; // another one was opened in the meantime
  openDetail(true);
  draw("detail", found, drawDetail);
}

async function refresh() {
  if (busy) {
    again = true;
    return;
  }
  busy = true;
  do {
    again = false;
    try {
      const query = new URLSearchParams(new FormData(document.forms.filters));
      query.set("limit", limit);
      const [summary, incidents] = await Promise.all([
        load("/api/summary"), load(`/api/incidents?${query}`), drawSelected(selected())]);
      draw("summary", summary, drawSummary);
      draw("timeline", incidents.timeline, drawTimeline);
      delete incidents.timeline;
      draw("incidents", incidents, drawIncidents);
      $("problem").hidden = true;
    } catch (error) {
      $("problem").textContent = error.status ? error.message : "Inci's web page is not answering.";
      $("problem").hidden = false;
    }
  } while (again);
  busy = false;
}

function setLive(on) {
  $("live").classList.toggle("on", on);
  $("live").textContent = on ? "Live" : "Reconnecting";
}

function listen() {
  const events = new EventSource("/api/events");
  events.addEventListener("change", refresh); // the server sends one right after connecting
  events.addEventListener("open", () => setLive(true));
  events.addEventListener("error", () => {
    setLive(false);
    if (events.readyState === EventSource.CLOSED) setTimeout(listen, 5000); // the browser gave up
  });
}

document.addEventListener("DOMContentLoaded", () => {
  const filters = document.forms.filters;
  let typing;
  const changed = () => {
    limit = PAGE;
    refresh();
  };
  filters.addEventListener("submit", (event) => event.preventDefault());
  filters.addEventListener("change", changed);
  filters.elements.q.addEventListener("input", () => {
    clearTimeout(typing);
    typing = setTimeout(changed, 250);
  });
  $("more").addEventListener("click", () => {
    limit = Math.min(limit + PAGE, 500);
    refresh();
  });
  addEventListener("hashchange", async () => {
    markSelected();
    await refresh();
    if (selected()) $("detail").focus({ preventScroll: innerWidth >= 1080 });
  });

  refresh();
  listen();
});
