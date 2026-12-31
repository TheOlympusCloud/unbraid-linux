//! How hard a backup's passphrase is to guess. It catches obvious patterns only, and says so.

use crate::model::graphemes;
use icu_normalizer::ComposingNormalizerBorrowed;
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;
use unicode_segmentation::UnicodeSegmentation;

/// Every passphrase has at least this many characters people see.
pub const MIN_PASS: usize = 8;

/// Why passphrase `pass` (typed again as `again`) can't save yet: none when it can, "" while there is nothing to say.
/// One guarding server `keys` must be rated hard.
pub fn pass_problem(pass: &str, again: &str, keys: bool) -> Option<String> {
    Some(match () {
        _ if keys && !pass.is_empty() && strength(pass).0 < 2 => {
            "With keys and passwords included, choose a passphrase that is harder to guess.".into()
        }
        _ if pass.is_empty() => String::new(),
        _ if graphemes(pass) < MIN_PASS => format!("A passphrase needs at least {MIN_PASS} characters."),
        _ if again.is_empty() => String::new(),
        _ if again != pass => "The two passphrases are different.".into(),
        _ => return None,
    })
}

/// How hard `pass` is to guess: 0 easy, 1 fair, 2 hard, and a sentence. It is judged with every decorated form folded to
/// its plain one (NFKC: ① is 1, ａ is a), in lower case, cut into words at spaces and ASCII punctuation:
/// - each word counts once: a word whose stem (the word without a number at its start or end) came before adds nothing,
///   nor does the punctuation after it, so "pass1 pass2 pass3" is one word; spaces add nothing;
/// - a common password counts as one character;
/// - in what is left, a character adds nothing when it repeats the one before, starts a stretch of two or more that
///   already appeared (and the number right after such a stretch of three or more: "pass1pass2"), or continues a walk: a
///   step to a neighbour in counting order (abc, 321, αβγ, 一二三) or on the keyboard (qaz, asd; a shifted digit is its
///   key), after such a step, or the same with every other character (q1w2e3).
///
/// Runs of one character count once before anything else, then up to 4,096 characters are looked at, so a long repeat at
/// the start doesn't hide what follows. Hard: four or more different words of three characters or more that count for 12
/// characters together, or 72 bits from the counted characters: a plain one (ASCII, a letter with a case or a digit in
/// any script) by the kinds of plain character used, any other (Han, emoji) 7, or 11 when those make up most of it.
pub fn strength(pass: &str) -> (u8, &'static str) {
    let p = ComposingNormalizerBorrowed::new_nfkc().normalize(pass).into_owned();
    let (words, kept) = distinct_words(&p);
    let chars = guessable(&kept);
    let plain: Vec<char> = p.graphemes(true).filter(|c| plain_char(c)).map(first).collect();
    let other = |c: &char| !c.is_whitespace() && !is(&LETTER, *c) && !is(&DIGIT, *c);
    let kinds = [
        (26, plain.iter().any(|c| c.is_lowercase())),
        (26, plain.iter().any(|c| c.is_uppercase())),
        (10, plain.iter().any(|c| is(&DIGIT, *c))),
        (33, plain.iter().any(other)),
    ];
    let pool: u32 = kinds.iter().filter(|(_, any)| *any).map(|(n, _)| n).sum();
    let rare = chars.iter().filter(|c| !plain_char(c)).count();
    let each = if 2 * rare > chars.len() { 11 } else { 7 };
    let bits = (chars.len() - rare) as f64 * f64::from(pool.max(2)).log2() + (rare * each) as f64;
    let four = chars.len() >= 12 && words.iter().filter(|w| w.len() >= 3 && guessable(w).len() >= 3).count() >= 4;
    if four || bits >= 72.0 {
        (2, "No obvious pattern found: the meter knows common ones only.")
    } else if bits >= 50.0 {
        (1, "Fair. Longer is safer: four or more words work well.")
    } else {
        (0, "Easy to guess. Four or more different words work well.")
    }
}

/// Passwords everyone tries first: each counts as one character ([`ONE`]) wherever it appears.
const COMMON: [&str; 12] = [
    "password", "passw0rd", "qwerty", "azerty", "letmein", "welcome", "iloveyou", "admin", "unbraid", "monkey",
    "dragon", "123456",
];
const ONE: &str = "\u{1}";

/// How many characters are looked at.
const MOST: usize = 4096;

fn category(names: &str) -> Regex {
    Regex::new(&format!(r"^[{names}]\z")).expect("Unicode categories")
}
static LETTER: LazyLock<Regex> = LazyLock::new(|| category(r"\p{L}"));
static DIGIT: LazyLock<Regex> = LazyLock::new(|| category(r"\p{Nd}"));
static NUMERAL: LazyLock<Regex> = LazyLock::new(|| category(r"\p{Nl}"));
static NUMBER: LazyLock<Regex> = LazyLock::new(|| category(r"\p{No}"));

fn is(r: &Regex, c: char) -> bool {
    r.is_match(c.encode_utf8(&mut [0; 4]))
}

fn first(c: &str) -> char {
    c.chars().next().unwrap_or_default()
}

/// The one code point `c` is, if it is one.
fn single(c: &str) -> Option<char> {
    let mut all = c.chars();
    all.next().filter(|_| all.next().is_none())
}

fn digit(c: &str) -> bool {
    single(c).is_some_and(|c| c.is_ascii_digit() || !c.is_ascii() && is(&DIGIT, c))
}

fn plain_char(c: &str) -> bool {
    let f = first(c);
    c.len() == 1 || f.is_lowercase() || f.is_uppercase() || digit(c)
}

/// The words of `p` in lower case, each common password one character, each stem once, and the characters that count.
fn distinct_words(p: &str) -> (Vec<Vec<String>>, Vec<String>) {
    let mut t = p.to_lowercase();
    for w in COMMON {
        t = t.replace(w, ONE);
    }
    let blank = |c: &str| c.trim().is_empty();
    let apart = |c: &str| blank(c) || (c.len() == 1 && c != ONE && !c.as_bytes()[0].is_ascii_alphanumeric());
    // Pieces: a word and the separators after it. Runs of one character first, then the cap.
    let mut pieces: Vec<(Vec<String>, Vec<String>)> = vec![Default::default()];
    let mut before = "";
    let runs = t.graphemes(true).filter(|c| std::mem::replace(&mut before, c) != *c);
    for c in runs.take(MOST) {
        let (word, after) = pieces.last_mut().expect("never empty");
        match (apart(c), after.is_empty()) {
            (true, _) => after.push(c.into()),
            (false, true) => word.push(c.into()),
            (false, false) => pieces.push((vec![c.into()], vec![])),
        }
    }
    let (mut stems, mut words, mut kept) = (HashSet::new(), vec![], vec![]);
    for (word, after) in pieces {
        let inner = |c: &String| !digit(c);
        let stem = match (word.iter().position(inner), word.iter().rposition(inner)) {
            (Some(a), Some(b)) => word[a..=b].to_vec(),
            _ => word.clone(),
        };
        if !word.is_empty() && !stems.insert(stem) {
            continue;
        }
        kept.extend(word.iter().cloned().chain(after.into_iter().filter(|c| !blank(c))));
        if !word.is_empty() {
            words.push(word);
        }
    }
    (words, kept)
}

/// Neighbouring letters and digits on a QWERTY, QWERTZ or AZERTY keyboard, both ways.
static KEYBOARD: LazyLock<HashSet<(char, char)>> = LazyLock::new(|| {
    let rows = [
        ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"],
        ["1234567890", "qwertzuiop", "asdfghjkl", "yxcvbnm"],
        ["1234567890", "azertyuiop", "qsdfghjklm", "wxcvbn"],
    ];
    let mut near = HashSet::new();
    for board in rows {
        let keys: Vec<(char, f64, usize)> = (board.iter().zip([0.0, 0.5, 0.75, 1.25]).enumerate())
            .flat_map(|(y, (row, off))| row.chars().enumerate().map(move |(x, c)| (c, x as f64 + off, y)))
            .collect();
        for a in &keys {
            for b in keys.iter().filter(|b| b.0 != a.0 && a.2.abs_diff(b.2) <= 1 && (a.1 - b.1).abs() <= 1.0) {
                near.insert((a.0, b.0));
            }
        }
    }
    near
});

/// Counting sequences whose neighbours aren't neighbours in Unicode: Chinese and Japanese numerals, the stems and
/// branches, the kana and Hangul orders, the Hebrew and Arabic alphabets.
static COUNTED: LazyLock<HashSet<(char, char)>> = LazyLock::new(|| {
    let orders = [
        "〇一二三四五六七八九十",
        "零一二三四五六七八九十百千万",
        "壹贰叁肆伍陆柒捌玖拾",
        "壹貳參肆伍陸柒捌玖拾",
        "甲乙丙丁戊己庚辛壬癸",
        "子丑寅卯辰巳午未申酉戌亥",
        "あいうえおかきくけこさしすせそたちつてとなにぬねのはひふへほまみむめもやゆよらりるれろわをん",
        "アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン",
        "가나다라마바사아자차카타파하",
        "ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌㅍㅎ",
        "אבגדהוזחטיכלמנסעפצקרשת",
        "ابتثجحخدذرزسشصضطظعغفقكلمنهوي",
    ];
    let pairs = orders.iter().flat_map(|o| o.chars().zip(o.chars().skip(1)));
    pairs.flat_map(|(a, b)| [(a, b), (b, a)]).collect()
});

/// A decimal digit's value in its own script: the ten of one follow each other in Unicode.
fn value(c: char) -> u32 {
    c.to_digit(10).unwrap_or_else(|| {
        let below = |n: &u32| char::from_u32(c as u32 - n).is_some_and(|b| is(&DIGIT, b));
        (1..10).take_while(below).count() as u32
    })
}

/// A shifted digit on a keyboard is that digit's key.
fn key(c: char) -> char {
    "!@#$%^&*()".find(c).map_or(c, |i| char::from(b"1234567890"[i]))
}

/// Whether `b` comes right after or before `a`: counting, in an alphabet, or on a keyboard.
fn step(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (single(a), single(b)) else { return false };
    if a.is_ascii() && b.is_ascii() {
        let (a, b) = (key(a), key(b));
        let plain = a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric();
        return plain && ((a as u32).abs_diff(b as u32) == 1 || KEYBOARD.contains(&(a, b)));
    }
    let both = |r: &Regex| is(r, a) && is(r, b);
    if both(&DIGIT) {
        return value(a).abs_diff(value(b)) == 1;
    }
    let letter = |c| is(&LETTER, c) || is(&NUMERAL, c);
    COUNTED.contains(&(a, b)) || (a as u32).abs_diff(b as u32) == 1 && (letter(a) && letter(b) || both(&NUMBER))
}

/// The characters of `s` that add to a guess.
fn guessable(s: &[String]) -> Vec<&str> {
    let mut c: Vec<&str> = s.iter().map(String::as_str).collect();
    c.dedup();
    c.truncate(MOST);
    // The longest stretch starting at `i` that already appeared before it.
    let seen = |i: usize| {
        let same = |j: usize| (0..i - j).take_while(|k| i + k < c.len() && c[j + k] == c[i + k]).count();
        (0..i).filter(|j| c[*j] == c[i]).map(same).max().unwrap_or(0)
    };
    let mut out = vec![];
    let mut i = 0;
    while i < c.len() {
        let l = seen(i);
        if l >= 2 {
            i += l;
            // A counter after a repeated word: "pass1pass2pass3".
            while l >= 3 && i < c.len() && digit(c[i]) {
                i += 1;
            }
            continue;
        }
        let walk = |by: usize| i >= 2 * by && step(c[i - 2 * by], c[i - by]) && step(c[i - by], c[i]);
        if !walk(1) && !walk(2) {
            out.push(c[i]);
        }
        i += 1;
    }
    out
}
