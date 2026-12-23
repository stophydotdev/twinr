use serde_json::{Value, json};

use crate::h2::frame::{SettingId, StreamId};
use crate::h2::{Dependency, H2Spec, PseudoHeader};

fn chrome_like() -> Value {
    serde_json::from_str(include_str!("../../../testdata/h2/chrome_like.json")).unwrap()
}

fn parse(json: &Value) -> Result<H2Spec, serde_json::Error> {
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
    assert_eq!(
        (priority.dependency, priority.weight.get()),
        (Dependency::LatestOpen, 256)
    );
    assert_eq!(spec.pseudo_order.get()[1], PseudoHeader::Authority);
    assert_eq!(spec.first_stream_id(), 1);
    let again: H2Spec = serde_json::from_str(&serde_json::to_string(&spec).unwrap()).unwrap();
    assert_eq!(again, spec);

    let mut json = chrome_like();
    json["settings"]
        .as_array_mut()
        .unwrap()
        .push([0x0a0a, 0xdead].into());
    json["priority_frames"] = json!([
        { "stream_id": 3, "priority": { "exclusive": false, "dependency": null, "weight": 201 } },
        { "stream_id": 13, "priority": { "exclusive": false, "dependency": null, "weight": 241 } }
    ]);
    json["first_stream_id"] = 3.into();
    let edited = parse(&json).unwrap();
    assert_eq!(edited.setting(SettingId(0x0a0a)), Some(0xdead));
    assert_eq!(edited.first_stream_id(), 15);
    json["priority_frames"] = json!([]);
    assert_eq!(parse(&json).unwrap().first_stream_id(), 3);
    let first = edited.priority_frames[0];
    assert_eq!(
        (first.stream_id, first.priority.weight.get()),
        (StreamId::new(3).unwrap(), 201)
    );
}

#[test]
fn impossible_values_and_unknown_fields_are_rejected_at_parse_time() {
    let edits: [(&str, Value); 8] = [
        ("/settings/1/1", 2.into()),
        ("/settings/2/1", 2_147_483_648_u64.into()),
        ("/connection_window_increment", 0.into()),
        ("/headers_priority/weight", 0.into()),
        ("/headers_priority/weight", 257.into()),
        ("/pseudo_order/3", ":method".into()),
        ("/hpack/rules/0/name", ":Method".into()),
        ("/window_update_percent", 100.into()),
    ];
    for (pointer, value) in edits {
        let mut json = chrome_like();
        *json.pointer_mut(pointer).unwrap() = value;
        assert!(parse(&json).is_err(), "{pointer} accepted");
    }
    let mut json = chrome_like();
    json["typo"] = true.into();
    assert!(parse(&json).is_err());
}
