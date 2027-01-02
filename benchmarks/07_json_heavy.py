import json


def main() -> None:
    payload = '{"zeta":99,"nested":{"b":2,"a":"alpha"},"role":"karana","alpha":1,"meta":{"k":7,"id":"vk-01"}}'
    total_len = 0
    acc = 0
    for i in range(10000):
        obj = json.loads(payload)
        canon = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        # Each Vyak json_lookup receives the canonical document independently.
        role = str(json.loads(canon)["role"])
        z = str(json.loads(canon)["zeta"])
        if i == 0:
            expected = '{"alpha":1,"meta":{"id":"vk-01","k":7},"nested":{"a":"alpha","b":2},"role":"karana","zeta":99}'
            if canon != expected or role != "karana" or z != "99":
                raise SystemExit(2)
        total_len += len(canon)
        acc = (acc * 131 + len(role) + len(z) + i) % 1000000007
    print(total_len)
    print(acc)


if __name__ == "__main__":
    main()
