use super::EARLY_BYTES;
use super::pages::{AKAMAI_REFERENCE, CF_CHALLENGE, HOME, IMPERVA_INCIDENT};
use super::pages::{HOLLOW, SHOWN};
use crate::verdict::glance::needed;
use crate::verdict::html::{Visible, attributes, declares};
use crate::verdict::markers::{WALLS, searched};
use crate::verdict::page::{Page, Test};
use crate::verdict::text::{contains_phrase_ci, find_ci, has_edge_id, has_reference_number};
use crate::verdict::walls;

#[test]
fn searches_ignore_ascii_case_and_survive_false_starts() {
    assert_eq!(
        find_ci(b"<TITLE>Just A Moment</TITLE>", b"just a moment"),
        Some(7)
    );
    assert_eq!(find_ci(b"cf-chl-bypass", b"CF-CHL"), Some(0));
    assert_eq!(find_ci(b"just a mo", b"just a moment"), None);
    assert_eq!(find_ci(b"", b""), Some(0));
    assert_eq!(find_ci(b"abc", b""), Some(0));
    assert_eq!(find_ci(b"", b"abc"), None);
    assert_eq!(find_ci(b"xxabc", b"abc"), Some(2));
    assert_eq!(find_ci(b"ababab", b"abab"), Some(0));
    assert_eq!(find_ci(b"aab", b"ab"), Some(1));
    assert_eq!(find_ci(b"abab", b"abc"), None);
    assert_eq!(find_ci(b"xxab", b"abc"), None);
}

#[test]
fn a_phrase_may_span_tags_and_white_space_but_nothing_else() {
    let phrase = ["incapsula", "incident", "id"];
    for text in [
        "Incapsula incident ID: 1",
        "x Incapsula <b>incident\n ID</b>",
        "Incapsula Incapsula incident id",
    ] {
        assert!(contains_phrase_ci(text.as_bytes(), &phrase), "{text}");
    }
    for text in [
        "Incapsula, incident ID",
        "Incapsulaincident ID",
        "Incapsula <incident ID",
        "incident ID",
    ] {
        assert!(!contains_phrase_ci(text.as_bytes(), &phrase), "{text}");
    }
}

#[test]
fn only_a_four_field_akamai_reference_counts() {
    for text in [
        "<P>Reference #18.2d351ab8.1557333295.a4e16ab</P>",
        "REFERENCE #0.a1b2c3d.1700000000.1a2b3c4",
        "reference reference #18.2d351ab8.1557333295.a4e16ab",
    ] {
        assert!(has_reference_number(text.as_bytes()), "{text}");
    }
    for text in [
        "Reference #4821",
        "Reference #18.2d351ab8.1557333295",
        "Reference #18.2d351ab8.15573.a4e16ab",
        "see reference 18.2d351ab8.1557333295.a4e16ab",
    ] {
        assert!(!has_reference_number(text.as_bytes()), "{text}");
    }
}

#[test]
fn an_akamai_edge_id_counts_however_it_is_labelled() {
    for text in [
        "Reference #18.2d351ab8.1557333295.a4e16ab",
        "Reference Error: 18.e1ce2e17.1797292058.c892f13",
        "Incident Number: 18.ccce2e17.1797292039.6fa5e8",
        "server.<br/>0.15ce2e17.1797292038.34b089a9</body>",
        "Reference&#32;&#35;18&#46;96645b17&#46;1797291341&#46;5c0e5b7",
    ] {
        assert!(has_edge_id(text.as_bytes()), "{text}");
    }
    for text in [
        "version 1180.2d351ab8.1557333295.a4e16ab",
        "v18.2d351ab8.1557333295.a4e16ab",
        "1.18.2d351ab8.155733",
        "18.2d351ab8.1557333295",
        "call 555.0100.1557333295.a4e16ab",
    ] {
        assert!(!has_edge_id(text.as_bytes()), "{text}");
    }
}

#[test]
fn one_pass_finds_each_wall_string_where_a_search_of_each_would() {
    let tests = || walls().flat_map(|wall| wall.rule.requires.iter().zip(&wall.searches));
    let every: String = tests()
        .flat_map(|(test, _)| searched(*test))
        .copied()
        .collect();
    let straddling = format!("{}{}", "x".repeat(EARLY_BYTES - 5), every.to_uppercase());
    let mut bodies = vec![
        every.clone(),
        every.to_uppercase(),
        straddling,
        String::new(),
    ];
    bodies.extend([CF_CHALLENGE, AKAMAI_REFERENCE, IMPERVA_INCIDENT, HOME].map(str::to_owned));
    let cut = [1, 2, 3, 5, 9, 100, 777].map(|len| every.get(..len).unwrap_or_default().to_owned());
    bodies.extend(cut);
    for body in &bodies {
        let body = body.as_bytes();
        let early = body.get(..EARLY_BYTES).unwrap_or(body);
        let found = WALLS.find(body, EARLY_BYTES);
        for (test, &mask) in tests() {
            agrees_with_find_ci(*test, mask, body, found.anywhere);
            agrees_with_find_ci(*test, mask, early, found.early);
        }
    }
}

#[test]
fn the_first_look_misses_no_string_a_rule_needs_wherever_it_is() {
    for string in walls().flat_map(|wall| needed(wall.rule)) {
        for before in (3_990..4_110).chain([0, 1, 255, 8_050, 8_090]) {
            let page = format!("{}{}", " ".repeat(before), string.to_ascii_uppercase());
            assert!(WALLS.may_hold(page.as_bytes()), "{string} after {before}");
        }
    }
    assert!(!WALLS.may_hold(HOME.as_bytes()));
}

#[test]
fn a_rule_that_names_statuses_names_only_refusals() {
    for test in walls().flat_map(|wall| wall.rule.requires) {
        let Test::Status(codes) = test else { continue };
        let refused = |code: &u16| Page::new(*code, &[], b"").refused();
        assert!(codes.iter().all(refused), "{codes:?}");
    }
}

fn agrees_with_find_ci(test: Test, mask: u128, body: &[u8], found: u128) {
    let strings = searched(test).iter();
    let held: Vec<bool> = strings
        .map(|s| find_ci(body, s.as_bytes()).is_some())
        .collect();
    assert_eq!(found & mask != 0, held.contains(&true), "{test:?}");
    assert_eq!(found & mask == mask, !held.contains(&false), "{test:?}");
}

#[test]
fn attributes_and_styles_are_read_like_a_browser() {
    let found: Vec<_> = attributes(br#" id=a class = "b c" hidden data-x='1>2' /"#).collect();
    let expected: [(&[u8], &[u8]); 5] = [
        (b"id", b"a"),
        (b"class", b"b c"),
        (b"hidden", b""),
        (b"data-x", b"1>2"),
        (b"/", b""),
    ];
    assert_eq!(found, expected);
    let style = b"color: red; Display : NONE !important";
    assert!(declares(style, b"display", b"none"));
    assert!(!declares(b"display: block", b"display", b"none"));
    assert!(!declares(b"x-display: none", b"display", b"none"));
}

#[test]
fn text_forms_and_media_are_counted_outside_hidden_markup() {
    let page = Visible::of(b"<form><p>a b</p><div hidden>cd</div><img src=x></form>1 < 2");
    assert_eq!((page.text, page.media, page.form), (5, true, true));
}

#[test]
fn the_early_hollow_check_agrees_with_a_full_scan() {
    let edges = [
        "<div hidden>text</div>",
        "<script>x</script><img>",
        "&nbsp; x",
    ];
    for body in HOLLOW.iter().chain(&SHOWN).chain(&edges) {
        let full = Visible::of(body.as_bytes()).shows_nothing();
        assert_eq!(Visible::nothing_in(body.as_bytes()), full, "{body}");
    }
}
