use super::{Walls, find_with};

#[test]
fn the_nfa_finds_every_string_the_dfa_finds() {
    let walls = Walls::new();
    walls.build_fast();
    let fast = walls.fast.get().unwrap();
    let every: String = walls.strings.concat();
    let shouting = every.to_ascii_uppercase();
    let overlapping: Vec<u8> = walls
        .strings
        .iter()
        .flat_map(|string| string.bytes().skip(1))
        .collect();
    let padded = format!("{}{every}{}", "x".repeat(20_000), "y".repeat(9));
    let noise: Vec<u8> = (0..70_000_u32)
        .map(|at| at.wrapping_mul(2_654_435_761).to_be_bytes()[0])
        .collect();
    let bodies = [
        b"".as_slice(),
        every.as_bytes(),
        shouting.as_bytes(),
        &overlapping,
        padded.as_bytes(),
        &noise,
    ];
    for body in bodies {
        for early_end in [0, 7, 16 * 1024, body.len()] {
            let found = find_with(fast, &walls.bits, body, early_end);
            assert_eq!(find_with(&walls.first, &walls.bits, body, early_end), found);
        }
    }
    assert_ne!(
        find_with(fast, &walls.bits, every.as_bytes(), every.len()).anywhere,
        0
    );
}

#[test]
fn the_any_page_search_finds_what_the_whole_search_finds_of_its_strings() {
    let walls = Walls::new();
    let every: String = walls.strings.concat();
    let shouting = every.to_ascii_uppercase();
    let late = format!("{}{every}", "x".repeat(20_000));
    let any_page = walls.any_page_bits.iter().fold(0, |mask, bit| mask | bit);
    assert_eq!(
        any_page.count_ones(),
        u32::try_from(walls.any_page_bits.len()).unwrap()
    );
    for body in [
        every.as_bytes(),
        shouting.as_bytes(),
        late.as_bytes(),
        b"".as_slice(),
    ] {
        for early_end in [0, 7, 16 * 1024, body.len()] {
            let whole = find_with(&walls.first, &walls.bits, body, early_end);
            let some = walls.find_on_any_page(body, early_end);
            assert_eq!(some.early, whole.early & any_page);
            assert_eq!(some.anywhere, whole.anywhere & any_page);
        }
    }
    assert_ne!(
        walls.find_on_any_page(every.as_bytes(), every.len()).early,
        0
    );
}
