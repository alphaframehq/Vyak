fn mix_step(x: i64, off: i64) -> i64 {
    (x * 17 + off) % 1000003
}

fn clamp_nonneg_plus_one(x: i64) -> i64 {
    assert!(x >= 0);
    let res = (x % 97) + 1;
    assert!(res >= 1);
    res
}

fn main() {
    let table: [i64; 8] = [11, 23, 37, 41, 53, 67, 79, 97];
    let mut acc: i64 = 1;
    let mut i: i64 = 0;
    while i < 50000 {
        let s1 = table[0] + table[3] + table[7];
        let v = mix_step(acc, s1);
        let mut b = 0;
        if v >= 0 {
            b = clamp_nonneg_plus_one(v);
        }
        acc = (v + b + table[5]) % 1000000007;
        i += 1;
    }
    println!("{acc}");
}
