def main() -> None:
    limit = 1_000_000
    is_prime = [1] * (limit + 1)
    is_prime[0] = 0
    is_prime[1] = 0

    p = 2
    while p * p <= limit:
        if is_prime[p] == 1:
            m = p * p
            while m <= limit:
                is_prime[m] = 0
                m += p
        p += 1

    count = 0
    checksum = 0
    for k in range(2, limit + 1):
        if is_prime[k] == 1:
            count += 1
            checksum = (checksum * 131 + k) % 1000000007
    print(count)
    print(checksum)


if __name__ == "__main__":
    main()
