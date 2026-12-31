//! When the running engine moves to the next block of stand-in addresses ([`compiler::fake_ranges`]). The engine never
//! hands an address to a second name while its block stays (an app still holding it would have its connections routed as
//! the other name), so a block running low is replaced by the next, at most once per [`SPACING`]: a flood of lookups can
//! then only make lookups of new names fail until the next move is due, never move anyone's traffic, and a block comes
//! back only after the seven others.

/// Addresses in one block: all but the network address, the engine's starting point and the broadcast address.
pub const CAPACITY: i32 = (1 << (32 - 18)) - 3;
/// What a block kept in memory, as here, never gives: measured, the engine refuses new names after 13,309 of them, with
/// this many still counted as left.
const UNUSED: i32 = 3_072;
/// Between two moves (ms): each restarts every tunnel.
pub const SPACING: i64 = 600_000;
/// How often the engine is asked how many are left (ms).
pub const EVERY: i64 = 15_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Nothing,
    Rotate,
    Wait,
    Exhausted,
}

/// `remaining`: what the engine can still hand out, negative while it runs none. `since`: milliseconds since the block
/// last changed (a start or a move).
pub fn step(remaining: i32, since: i64) -> Step {
    let left = remaining - UNUSED;
    if remaining < 0 || 4 * left >= CAPACITY - UNUSED {
        Step::Nothing // a quarter or more left
    } else if since < SPACING {
        if left <= 0 { Step::Exhausted } else { Step::Wait }
    } else {
        Step::Rotate
    }
}

/// Milliseconds to the next check after `step` at `since`: [`EVERY`], or less when a low block waits for the spacing,
/// so the move comes as soon as it is due.
pub fn next_check(step: Step, since: i64) -> i64 {
    match step {
        Step::Wait | Step::Exhausted => (SPACING - since).clamp(1, EVERY),
        Step::Nothing | Step::Rotate => EVERY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{fake_ranges, ipv4};

    #[test]
    fn a_block_holds_16381_addresses() {
        assert_eq!(16_381, CAPACITY);
        for range in fake_ranges() {
            assert_eq!(CAPACITY, (1 << (32 - ipv4(&range).unwrap().1)) - 3, "{range}");
        }
    }

    #[test]
    fn less_than_a_quarter_left_moves_to_the_next_block() {
        let quarter = UNUSED + 3_328; // of the 13,309 it gives: the first count that is still a quarter
        assert_eq!(Step::Nothing, step(quarter, SPACING));
        assert_eq!(Step::Rotate, step(quarter - 1, SPACING));
        assert_eq!(Step::Rotate, step(UNUSED + 1, SPACING * 5));
        assert_eq!(Step::Rotate, step(UNUSED, SPACING));
        assert_eq!(Step::Rotate, step(0, SPACING));
    }

    #[test]
    fn plenty_left_or_no_table_does_nothing() {
        for since in [0, SPACING * 9] {
            assert_eq!(Step::Nothing, step(CAPACITY, since));
            assert_eq!(Step::Nothing, step(-1, since)); // the engine runs none
        }
    }

    #[test]
    fn running_low_again_waits_for_the_spacing() {
        assert_eq!(Step::Wait, step(6_000, 0));
        assert_eq!(Step::Wait, step(UNUSED + 1, SPACING - 1));
        assert_eq!(Step::Exhausted, step(UNUSED, SPACING - 1));
        assert_eq!(Step::Exhausted, step(0, SPACING - 1));
        assert_eq!(Step::Rotate, step(UNUSED + 1, SPACING));
    }

    #[test]
    fn the_next_check_comes_when_the_move_is_due() {
        assert_eq!(EVERY, next_check(Step::Nothing, SPACING - 1));
        assert_eq!(EVERY, next_check(Step::Rotate, SPACING));
        assert_eq!(EVERY, next_check(Step::Wait, 0));
        assert_eq!(4_000, next_check(Step::Wait, SPACING - 4_000));
        assert_eq!(1, next_check(Step::Exhausted, SPACING - 1));
        assert_eq!(1, next_check(Step::Exhausted, SPACING + 5)); // a slow count: already due
    }

    /// A page that asks for new names without end: blocks change every ten minutes, never sooner, and one comes back
    /// only after the seven others.
    #[test]
    fn a_flood_moves_at_most_once_per_spacing() {
        let (mut now, mut changed, mut block, mut left) = (0_i64, 0_i64, 0, CAPACITY);
        let mut moves = vec![];
        while moves.len() < 9 {
            left = (left - 5_000).max(0);
            let s = step(left, now - changed);
            if s == Step::Rotate {
                block = crate::compiler::next_block(block, false);
                (changed, left) = (now, CAPACITY);
                moves.push((now, block));
            }
            now += next_check(s, now - changed);
        }
        assert!(moves.windows(2).all(|w| w[1].0 - w[0].0 >= SPACING), "{moves:?}");
        assert!(moves.windows(2).all(|w| w[1].0 - w[0].0 <= SPACING + EVERY), "{moves:?}");
        for (k, (_, b)) in moves.iter().enumerate().skip(7) {
            assert!(moves[k - 7..k].iter().all(|(_, other)| other != b), "{moves:?}");
        }
    }
}
