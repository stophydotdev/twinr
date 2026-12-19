use std::time::SystemTime;

use super::{Priority, Stored, alive, site};

/// Chrome's `CookieMonster` limits: a registrable domain past `DOMAIN_MAX` cookies is purged down
/// to `DOMAIN_MAX - DOMAIN_PURGE`, the jar past `MAX` down to `MAX - PURGE`.
const DOMAIN_MAX: usize = 180;
const DOMAIN_PURGE: usize = 30;
const MAX: usize = 3300;
const PURGE: usize = 300;

const QUOTA_LOW: usize = 30;
const QUOTA_MEDIUM: usize = 50;
const QUOTA_HIGH: usize = DOMAIN_MAX - DOMAIN_PURGE - QUOTA_LOW - QUOTA_MEDIUM;

/// The order a crowded domain purges in, each round keeping a priority's quota of its newest
/// cookies and, when it protects secure cookies, every secure cookie of that priority.
const ROUNDS: [(Priority, usize, bool); 6] = [
    (Priority::Low, QUOTA_LOW, true),
    (Priority::Low, QUOTA_LOW, false),
    (Priority::Medium, QUOTA_MEDIUM, true),
    (Priority::High, QUOTA_HIGH, true),
    (Priority::Medium, QUOTA_MEDIUM, false),
    (Priority::High, QUOTA_HIGH, false),
];

/// Purges the registrable domain `home` once it holds more than 180 cookies: expired cookies
/// first, then Chrome's six rounds down to 150. A jar of 180 or fewer is not searched.
pub(super) fn purge_site(cookies: &mut Vec<Stored>, now: SystemTime, home: &str) {
    if cookies.len() <= DOMAIN_MAX {
        return;
    }
    let in_site = |stored: &Stored| site(&stored.cookie) == home;
    if cookies.iter().filter(|stored| in_site(stored)).count() <= DOMAIN_MAX {
        return;
    }
    cookies.retain(|stored| !in_site(stored) || alive(&stored.cookie, now));
    let mut order: Vec<usize> = (0..cookies.len())
        .filter(|&index| cookies.get(index).is_some_and(in_site))
        .collect();
    if order.len() <= DOMAIN_MAX {
        return;
    }
    order.sort_by_key(|&index| least_recent(cookies, index));
    let mut goal = order.len() - (DOMAIN_MAX - DOMAIN_PURGE);
    let mut doomed = Vec::new();
    for (priority, quota, protect_secure) in ROUNDS {
        let round = purge_round(
            cookies,
            &mut order,
            (priority, quota),
            (protect_secure, goal),
        );
        goal -= round.len();
        doomed.extend(round);
    }
    remove(cookies, &doomed);
}

fn purge_round(
    cookies: &[Stored],
    order: &mut Vec<usize>,
    (priority, quota): (Priority, usize),
    (protect_secure, goal): (bool, usize),
) -> Vec<usize> {
    let mut doomed = Vec::new();
    let of_priority = |index: &usize| {
        cookies
            .get(*index)
            .is_some_and(|s| s.cookie.priority == priority)
    };
    let secure = |index: &usize| cookies.get(*index).is_some_and(|s| s.cookie.secure);
    let total = order.iter().filter(|index| of_priority(index)).count();
    if total <= quota {
        return doomed;
    }
    let protected = if protect_secure {
        order
            .iter()
            .filter(|index| of_priority(index) && secure(index))
            .count()
            .max(quota)
    } else {
        quota
    };
    let mut deletable = total - protected;
    let mut removed = 0;
    order.retain(|index| {
        let eligible = of_priority(index) && !(protect_secure && secure(index));
        let drop = eligible && removed < goal && deletable > 0;
        if drop {
            removed += 1;
            deletable -= 1;
            doomed.push(*index);
        }
        !drop
    });
    doomed
}

/// Purges the jar once it holds more than 3300 cookies: expired cookies first, then down to 3000,
/// non-secure cookies before secure ones, each least recently used first.
///
/// Chrome also spares cookies used in the last 30 days from this purge; twinr does not, so the jar
/// never exceeds its limit.
pub(super) fn purge_jar(cookies: &mut Vec<Stored>, now: SystemTime) {
    if cookies.len() <= MAX {
        return;
    }
    cookies.retain(|stored| alive(&stored.cookie, now));
    if cookies.len() <= MAX {
        return;
    }
    let goal = cookies.len() - (MAX - PURGE);
    let mut order: Vec<usize> = (0..cookies.len()).collect();
    order.sort_by_key(|&index| {
        let secure = cookies
            .get(index)
            .is_some_and(|stored| stored.cookie.secure);
        (secure, least_recent(cookies, index))
    });
    order.truncate(goal);
    remove(cookies, &order);
}

fn least_recent(
    cookies: &[Stored],
    index: usize,
) -> (Option<SystemTime>, Option<SystemTime>, usize) {
    let stored = cookies.get(index);
    (stored.map(|s| s.accessed), stored.map(|s| s.created), index)
}

fn remove(cookies: &mut Vec<Stored>, doomed: &[usize]) {
    let mut index = 0;
    cookies.retain(|_| {
        index += 1;
        !doomed.contains(&(index - 1))
    });
}

#[cfg(test)]
mod tests;
