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
            let found = find_with(fast, body, early_end);
            assert_eq!(find_with(&walls.first, body, early_end), found);
        }
    }
    assert_ne!(find_with(fast, every.as_bytes(), every.len()).anywhere, 0);
}
