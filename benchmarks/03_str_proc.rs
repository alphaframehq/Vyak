fn main() {
    let raw = "  vyak-panini::αβγ::utf8  ";
    let mut hits: i64 = 0;
    let mut acc: i64 = 0;
    for _ in 0..400 {
        let trimmed = raw.trim();
        let replaced = trimmed.replace("utf8", "wasm32");
        let mut joined = String::with_capacity(replaced.len() + 6);
        joined.push_str(&replaced);
        joined.push_str("::step");
        if joined.contains("wasm32") {
            hits += 1;
        }
        for &byte in joined.as_bytes() {
            acc = (acc * 31 + i64::from(byte)) % 1000000007;
        }
    }
    println!("{hits}");
    println!("{acc}");
}
