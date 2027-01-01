import json


def main() -> None:
    payload = '{"zeta":99,"nested":{"b":2,"a":"alpha"},"role":"karana","alpha":1,"meta":{"k":7,"id":"vk-01"}}'
    total_len = 0
    acc = 0
    for i in range(10000):
        obj = json.loads(payload)
        canon = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        parsed = json.loads(canon)
        role = str(parsed.get("role", ""))
        z = str(parsed.get("zeta", "0"))
        total_len += len(canon)
        acc = (acc * 131 + len(role) + len(z) + i) % 1000000007
    print(total_len)
    print(acc)


if __name__ == "__main__":
    main()
