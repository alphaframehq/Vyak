def mix_step(x: int, off: int) -> int:
    return (x * 17 + off) % 1000003


def clamp_nonneg_plus_one(x: int) -> int:
    assert x >= 0
    res = (x % 97) + 1
    assert res >= 1
    return res


def main() -> None:
    table = [11, 23, 37, 41, 53, 67, 79, 97]
    acc = 1
    i = 0
    while i < 50000:
        s1 = table[0] + table[3] + table[7]
        v = mix_step(acc, s1)
        b = 0
        if v >= 0:
            b = clamp_nonneg_plus_one(v)
        acc = (v + b + table[5]) % 1000000007
        i += 1
    print(acc)


if __name__ == "__main__":
    main()
