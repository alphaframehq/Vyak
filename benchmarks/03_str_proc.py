def main() -> None:
    raw = "  vyak-panini::αβγ::utf8  "
    hits = 0
    acc = 0
    for _ in range(400):
        trimmed = raw.strip()
        replaced = trimmed.replace("utf8", "wasm32")
        joined = replaced + "::step"
        if "wasm32" in joined:
            hits += 1
        for byte in joined.encode("utf-8"):
            acc = (acc * 31 + byte) % 1000000007
    print(hits)
    print(acc)


if __name__ == "__main__":
    main()
