use crate::frame::{PriorityFrame, SettingId, StreamId};
use crate::{Dependency, H2Spec, PseudoHeader};

const CHROME_LIKE: &str = include_str!("../../testdata/chrome_like.json");

fn chrome_like() -> serde_json::Value {
    serde_json::from_str(CHROME_LIKE).unwrap()
}

fn parse(json: &serde_json::Value) -> Result<H2Spec, serde_json::Error> {
    serde_json::from_value(json.clone())
}

#[test]
fn a_persona_spec_parses_and_round_trips() {
    let spec = parse(&chrome_like()).unwrap();
    let ids: Vec<u16> = spec.settings.iter().map(|setting| setting.id().0).collect();
    assert_eq!(ids, [1, 2, 4, 6]);
    assert_eq!(
        spec.setting(SettingId::INITIAL_WINDOW_SIZE),
        Some(6_291_456)
    );
    assert_eq!(spec.connection_window_increment.unwrap().get(), 15_663_105);
    let priority = spec.headers_priority.unwrap();
    assert_eq!(priority.dependency, Dependency::LatestOpen);
    assert_eq!(priority.weight.wire(), 0xff);
    assert_eq!(spec.pseudo_order.get()[1], PseudoHeader::Authority);
    assert_eq!(spec.first_stream_id(), 1);
    let again: H2Spec = serde_json::from_str(&serde_json::to_string(&spec).unwrap()).unwrap();
    assert_eq!(again, spec);
}

#[test]
fn impossible_values_are_rejected_at_parse_time() {
    let edits: [(&str, serde_json::Value); 7] = [
        ("/settings/1/1", 2.into()),
        ("/settings/2/1", 2_147_483_648_u64.into()),
        ("/connection_window_increment", 0.into()),
        ("/headers_priority/weight", 0.into()),
        ("/headers_priority/weight", 257.into()),
        ("/pseudo_order/3", ":method".into()),
        ("/hpack/rules/0/name", ":Method".into()),
    ];
    for (pointer, value) in edits {
        let mut json = chrome_like();
        *json.pointer_mut(pointer).unwrap() = value;
        assert!(parse(&json).is_err(), "{pointer} accepted");
    }
}

#[test]
fn unknown_settings_and_fields() {
    let mut json = chrome_like();
    json["settings"]
        .as_array_mut()
        .unwrap()
        .push([0x0a0a, 0xdead].into());
    assert_eq!(
        parse(&json).unwrap().setting(SettingId(0x0a0a)),
        Some(0xdead)
    );
    json["typo"] = true.into();
    assert!(parse(&json).is_err());
}

#[test]
fn priority_frames_move_the_first_stream() {
    let mut json = chrome_like();
    json["priority_frames"] = serde_json::json!([
        { "stream_id": 3, "priority": { "exclusive": false, "dependency": null, "weight": 201 } },
        { "stream_id": 13, "priority": { "exclusive": false, "dependency": null, "weight": 241 } }
    ]);
    let spec = parse(&json).unwrap();
    assert_eq!(spec.first_stream_id(), 15);
    let first: &PriorityFrame = &spec.priority_frames[0];
    assert_eq!(first.stream_id, StreamId::new(3).unwrap());
    assert_eq!(first.priority.weight.get(), 201);
}
