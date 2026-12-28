//! AM-MEP pilot. Only public IDs enter previews. Replay uses embedded fixtures.
use super::{js, obj, parse, sha256, J};
use std::collections::{BTreeMap, BTreeSet};

const MISSION: &str = include_str!("../../research/shadow-mesh/mission.json");
const SEED: &str = include_str!("../../research/shadow-mesh/entry.json");
const REQUESTS: [&str; 6] = [
    "persian", "arabic-indic", "divide", "reason/empty",
    "reason/personal_email", "reason/overflow",
];
const ROUNDS: usize = 6;
type Set = BTreeSet<String>;
type Catalog = BTreeMap<String, Set>;

fn words(value: Option<&J>) -> Result<Vec<String>, String> {
    let Some(J::A(items)) = value else { return Err("expected list".into()) };
    items.iter().map(|item| item.s().map(str::to_owned).ok_or_else(|| "expected text".into())).collect()
}

fn coverage(ids: &[String], catalog: &Catalog) -> Option<Set> {
    if ids.len() != 8 || ids.iter().collect::<BTreeSet<_>>().len() != 8 { return None; }
    let mut result = Set::new();
    for key in ids { result.extend(catalog.get(key)?.iter().cloned()); }
    Some(result)
}

fn eligible(tags: &Set) -> bool {
    tags.iter().filter(|s| s.starts_with("verdict/")).count() == 4
}

fn labels(ids: &[String], catalog: &Catalog) -> Option<Set> {
    coverage(ids, catalog).filter(eligible)
}

pub(super) fn mission() -> Result<J, String> {
    let packet = parse(MISSION)?;
    if packet.get("mission") != Some(&js("shadow-coverage-01"))
        || packet.get("local_only") != Some(&J::B(true)) {
        return Err("mission boundary".into());
    }
    Ok(packet)
}

fn catalog_from(manifest: &J) -> Result<Catalog, String> {
    let Some(J::O(rows)) = manifest.get("tags") else { return Err("missing tags".into()) };
    let mut catalog = Catalog::new();
    for (key, value) in rows {
        catalog.insert(key.clone(), words(Some(value))?.into_iter().collect());
    }
    if catalog.len() != 48 || rows.len() != 48 { return Err("catalog size".into()); }
    Ok(catalog)
}

pub(super) fn preview_tool() -> J {
    let array = obj(vec![
        ("type", js("array")), ("items", obj(vec![("type", js("string"))])),
        ("minItems", J::F(8.0)), ("maxItems", J::F(8.0)), ("uniqueItems", J::B(true)),
    ]);
    obj(vec![
        ("name", js("shadow_preview")),
        ("description", js("Preview coverage of eight catalog IDs without storing or signing the entry")),
        ("inputSchema", obj(vec![
            ("type", js("object")), ("properties", obj(vec![("ids", array)])),
            ("required", J::A(vec![js("ids")])), ("additionalProperties", J::B(false)),
        ])),
    ])
}

pub(super) fn preview(input: &J) -> Result<J, String> {
    if !matches!(input, J::O(pairs) if pairs.len() == 1) {
        return Err("unexpected fields".into());
    }
    let mut ids = words(input.get("ids"))?;
    let manifest = mission()?;
    let catalog = catalog_from(&manifest)?;
    let tags = coverage(&ids, &catalog).ok_or("invalid selection")?;
    let all: Set = catalog.values().flatten().cloned().collect();
    let missing: Vec<String> = all.difference(&tags).cloned().collect();
    let valid = eligible(&tags);
    let special = valid && tags.len() >= 18 && REQUESTS[..3].iter().all(|t| tags.contains(*t));
    let examples = manifest.get("examples").ok_or("examples")?;
    let mut best = 0;
    for name in ["edges", "stride"] {
        let baseline = labels(&words(examples.get(name))?, &catalog).ok_or("baseline")?;
        best = best.max(baseline.len());
    }
    ids.sort();
    let selection = J::A(vec![
        manifest.get("mission").ok_or("mission")?.clone(),
        manifest.get("dataset_sha256").ok_or("dataset")?.clone(), strings(&ids),
    ]);
    let next = if !valid { "cover all four verdicts" }
        else if !special { "cover 18 tags including Persian digits, Arabic-Indic digits and division" }
        else { "reproduce this selection and challenge a missing tag" };
    Ok(obj(vec![
        ("mission", js("shadow-coverage-01")),
        ("selection_sha256", js(&sha256(selection.dump().as_bytes()))),
        ("eligible", J::B(valid)), ("covered", J::F(tags.len() as f64)),
        ("delta", J::F(tags.len() as f64 - best as f64)),
        ("extension_met", J::B(special)), ("missing", strings(&missing)),
        ("next_challenge", js(next)), ("signed", J::B(false)), ("promotion", J::B(false)),
    ]))
}

// One bounded mutation: exchange one case and retain all three extension tags.
fn specialize(seed: &[String], catalog: &Catalog, required: &[String]) -> Result<(Vec<String>, usize), String> {
    let mut considered = 0;
    for i in 0..seed.len() {
        for key in catalog.keys() {
            if seed.contains(key) { continue; }
            considered += 1;
            let mut ids = seed.to_vec();
            ids[i] = key.clone();
            if let Some(tags) = labels(&ids, catalog) {
                if tags.len() >= 18 && REQUESTS[..3].iter().all(|tag| tags.contains(*tag))
                    && required.iter().all(|tag| tags.contains(tag)) {
                    return Ok((ids, considered));
                }
            }
        }
    }
    Err("no eligible one-swap variant".into())
}

struct Edge { weight: u32, seen: u32, hits: u32, misses: u32 }
impl Edge {
    fn new() -> Self { Self { weight: 500, seen: 0, hits: 0, misses: 0 } }
    fn observe(&mut self, hit: bool) {
        self.seen += 1;
        if hit { self.hits += 1; } else { self.misses += 1; }
        self.weight = (3 * self.weight + if hit { 1000 } else { 0 }) / 4;
    }
}

fn strings(values: &[String]) -> J { J::A(values.iter().map(|s| js(s)).collect()) }

// Equal observation budget with fixed and rotating policies. Only update the
// selected method. A miss initially lets an untried method take its turn.
fn selected_only(tags: &[Set]) -> J {
    let mut trace = Vec::new();
    let mut successes = 0usize;
    for topic in REQUESTS {
        let mut edges: Vec<_> = tags.iter().map(|_| Edge::new()).collect();
        for _ in 0..ROUNDS {
            let mut selected = 0;
            for i in 1..edges.len() {
                if edges[i].weight > edges[selected].weight { selected = i; }
            }
            let hit = tags[selected].contains(topic);
            successes += hit as usize;
            edges[selected].observe(hit);
            trace.push(J::F(selected as f64));
        }
    }
    obj(vec![("hits", J::F(successes as f64)), ("lookups", J::F(trace.len() as f64)),
             ("route_indices", J::A(trace))])
}

// Re-run after removing or replacing one method, starting from the same weights.
fn full_feedback_hits(tags: &[Set]) -> usize {
    let mut hits = 0;
    for topic in REQUESTS {
        let mut edges: Vec<_> = tags.iter().map(|_| Edge::new()).collect();
        for _ in 0..ROUNDS {
            let mut selected = 0;
            for i in 1..tags.len() {
                if edges[i].weight > edges[selected].weight { selected = i; }
            }
            hits += tags[selected].contains(topic) as usize;
            for (edge, result) in edges.iter_mut().zip(tags) {
                edge.observe(result.contains(topic));
            }
        }
    }
    hits
}

pub(super) fn run() -> Result<J, String> {
    let manifest = mission()?;
    let seed = parse(SEED)?;
    let id = js("shadow-coverage-01");
    if seed.get("mission") != Some(&id) {
        return Err("mission boundary".into());
    }
    let catalog = catalog_from(&manifest)?;
    let examples = manifest.get("examples").ok_or("missing examples")?;
    let parent = words(seed.get("ids"))?;
    labels(&parent, &catalog).ok_or("invalid parent")?;
    let (variant, attempts) = specialize(&parent, &catalog, &[])?;
    let names = ["greedy", "edges", "stride", "multilingual", "one-swap"];
    let methods = [words(examples.get("greedy"))?, words(examples.get("edges"))?,
                   words(examples.get("stride"))?, parent, variant];
    let mut tags = Vec::new();
    for ids in &methods { tags.push(labels(ids, &catalog).ok_or("invalid route")?); }
    let static_hits = tags.iter().map(|set| {
        ROUNDS * REQUESTS.iter().filter(|&&t| set.contains(t)).count()
    }).max().unwrap_or(0);
    let unreachable: Vec<String> = REQUESTS.iter()
        .filter(|&&t| !tags.iter().any(|set| set.contains(t)))
        .map(|&t| t.to_owned()).collect();
    let mut log = Vec::new();
    let mut links = Vec::new();
    let mut adaptive = 0;
    let mut fixed = 0;
    let mut cycle = 0;
    let mut previous = sha256(MISSION.replace("\r\n", "\n").as_bytes());
    let root = previous.clone();
    for topic in REQUESTS {
        let mut edges: Vec<_> = names.iter().map(|_| Edge::new()).collect();
        for round in 0..ROUNDS {
            if std::env::var_os("ECI_SHADOW_STOP").is_some() { return Err("stopped".into()); }
            // Decide before observing. Full feedback is possible only in this offline catalog.
            let mut chosen = 0;
            for k in 1..edges.len() {
                if edges[k].weight > edges[chosen].weight { chosen = k; }
            }
            let hit = tags[chosen].contains(topic);
            let fixed_hit = tags[0].contains(topic);
            let cycle_hit = tags[round % tags.len()].contains(topic);
            adaptive += hit as usize;
            fixed += fixed_hit as usize;
            cycle += cycle_hit as usize;
            let before = edges[chosen].weight;
            for (edge, result) in edges.iter_mut().zip(&tags) { edge.observe(result.contains(topic)); }
            let event = obj(vec![("previous", js(&previous)), ("topic", js(topic)),
                ("round", J::F(round as f64)), ("route", js(names[chosen])),
                ("before", J::F(before as f64)), ("after", J::F(edges[chosen].weight as f64)),
                ("hit", J::B(hit)), ("fixed", J::B(fixed_hit)), ("cycle", J::B(cycle_hit))]);
            previous = sha256(event.dump().as_bytes());
            log.push(event);
        }
        for (i, edge) in edges.iter().enumerate() {
            links.push(obj(vec![("topic", js(topic)), ("route", js(names[i])),
                ("weight", J::F(edge.weight as f64)), ("seen", J::F(edge.seen as f64)),
                ("hits", J::F(edge.hits as f64)), ("misses", J::F(edge.misses as f64))]));
        }
    }
    let ablations = names.iter().enumerate().map(|(i, name)| {
        let mut remaining = tags.clone();
        remaining.remove(i);
        let reduced = full_feedback_hits(&remaining);
        obj(vec![("without", js(name)), ("hits", J::F(reduced as f64)),
                 ("delta", J::F(adaptive as f64 - reduced as f64))])
    }).collect();
    // Reuse a slot. The original measurements remain in the report.
    let (repair, checked) = specialize(&methods[4], &catalog, &unreachable)?;
    let mut repaired = tags.clone();
    repaired[4] = labels(&repair, &catalog).ok_or("bad replacement")?;
    let lost: Vec<_> = tags[4].difference(&repaired[4]).cloned().collect();
    let replacement = obj(vec![
        ("parent", js(names[4])), ("ids", strings(&repair)),
        ("considered", J::F(checked as f64)), ("lost", strings(&lost)),
        ("covered", J::F(repaired[4].len() as f64)),
        ("selected_only", selected_only(&repaired)),
        ("adaptive_hits", J::F(full_feedback_hits(&repaired) as f64)),
        ("feedback_lookups", J::F((log.len() * repaired.len()) as f64)),
        ("post_hoc", J::B(true)), ("promotion", J::B(false)),
    ]);
    Ok(obj(vec![
        ("protocol", js("AM-MEP/0.1")), ("mission", id), ("mode", js("offline-shadow")),
        ("replacement", replacement),
        ("manifest_sha256", js(&root)), ("events_sha256", js(&previous)),
        ("proposal", obj(vec![("parent", js("multilingual")), ("ids", strings(&methods[4])),
            ("considered", J::F(attempts as f64)), ("covered", J::F(tags[4].len() as f64))])),
        ("decisions", J::F(log.len() as f64)), ("fixed_hits", J::F(fixed as f64)),
        ("cycle_hits", J::F(cycle as f64)), ("adaptive_hits", J::F(adaptive as f64)),
        ("best_static_hindsight_hits", J::F(static_hits as f64)),
        ("unreachable", strings(&unreachable)),
        ("portfolio_ceiling", J::F(((REQUESTS.len() - unreachable.len()) * ROUNDS) as f64)),
        ("selected_only", selected_only(&tags)),
        ("feedback_lookups", J::F((log.len() * names.len()) as f64)),
        ("events", J::A(log)), ("edges", J::A(links)), ("ablations", J::A(ablations)),
        ("external_nodes", J::F(0.0)), ("promotion", J::B(false)),
        ("independent_evidence", J::B(false)), ("fitness", J::N), ("poic", J::N),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_matches_python_trace_and_ablation() {
        let expected = parse(include_str!("../../research/shadow-mesh/reference.json")).unwrap();
        let actual = run().unwrap();
        for field in ["events_sha256", "manifest_sha256", "adaptive_hits", "cycle_hits",
                      "fixed_hits", "decisions", "feedback_lookups", "promotion",
                      "best_static_hindsight_hits", "portfolio_ceiling", "unreachable"] {
            assert_eq!(actual.get(field), expected.get(field), "{field}");
        }
        let Some(J::A(rows)) = actual.get("ablations") else { panic!("no ablations") };
        assert_eq!(rows.len(), 5);
        for (row, delta) in rows.iter().zip([1, 5, 0, 0, 0]) {
            assert_eq!(row.get("delta"), Some(&J::F(delta as f64)));
        }
    }

    #[test]
    fn preview_matches_receipts_without_state_changes() {
        use super::super::{handle, mcp, State};
        let mut st = State::default();
        let (code, challenge) = handle(&mut st, "GET", "/v1/shadow/coverage", &J::N, "pilot");
        assert_eq!(code, 200);
        assert_eq!(challenge, mission().unwrap());
        for raw in [
            include_str!("../../research/shadow-mesh/example.json"),
            include_str!("../../research/shadow-mesh/multilingual.json"),
            include_str!("../../research/shadow-mesh/variant.json"),
            include_str!("../../research/shadow-mesh/repair.json"),
        ] {
            let receipt = parse(raw).unwrap();
            let packet = receipt.get("packet").unwrap();
            let ids = packet.get("entry").unwrap().get("ids").unwrap();
            let args = obj(vec![("ids", ids.clone())]);
            let (status, result) = handle(&mut st, "POST", "/v1/shadow/coverage/preview", &args, "pilot");
            assert_eq!(status, 200);
            for field in ["selection_sha256", "covered", "eligible", "delta", "extension_met"] {
                assert_eq!(result.get(field), packet.get(field), "{field}");
            }
            let req = obj(vec![("method", js("tools/call")), ("params", obj(vec![
                ("name", js("shadow_preview")), ("arguments", args),
            ]))]);
            let reply = mcp(&mut st, &req, "pilot");
            let Some(J::A(content)) = reply.get("result").unwrap().get("content") else { panic!("no result") };
            assert_eq!(content[0].get("text"), Some(&js(&result.dump())));
        }
        let extra = obj(vec![("ids", J::A(vec![])), ("extra", js("ignored"))]);
        assert_eq!(handle(&mut st, "POST", "/v1/shadow/coverage/preview", &extra, "pilot").0, 400);
        assert!(st.ledger.is_empty() && st.islands.is_empty());
    }

    #[test]
    fn reject_unknown_or_repeated_cases() {
        let catalog = Catalog::new();
        assert!(labels(&vec!["x".into(); 8], &catalog).is_none());
        let unknown: Vec<String> = (0..8).map(|i| i.to_string()).collect();
        assert!(labels(&unknown, &catalog).is_none());
    }
}
