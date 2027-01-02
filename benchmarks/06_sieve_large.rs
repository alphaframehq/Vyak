fn main() {
    let limit: usize = 1_000_000;
    let mut is_prime = vec![1i64; limit + 1];
    is_prime[0] = 0;
    is_prime[1] = 0;

    let mut p: usize = 2;
    while p * p <= limit {
        if is_prime[p] == 1 {
            let mut m = p * p;
            while m <= limit {
                is_prime[m] = 0;
                m += p;
            }
        }
        p += 1;
    }

    let mut count: i64 = 0;
    let mut checksum: i64 = 0;
    let mut k: usize = 2;
    while k <= limit {
        if is_prime[k] == 1 {
            count += 1;
            checksum = (checksum * 131 + (k as i64)) % 1000000007;
        }
        k += 1;
    }
    println!("{count}");
    println!("{checksum}");
}
