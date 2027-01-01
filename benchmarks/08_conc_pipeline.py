import queue
import threading


def work_hash(seed: int, rounds: int) -> int:
    h = (seed * 131 + 17) % 1000000007
    for _ in range(rounds):
        h = (h * 1103515245 + 12345) % 1000000007
    return h


def main() -> None:
    ch_in1: "queue.Queue[int]" = queue.Queue(maxsize=16)
    ch_in2: "queue.Queue[int]" = queue.Queue(maxsize=16)
    ch_out1: "queue.Queue[int]" = queue.Queue(maxsize=16)
    ch_out2: "queue.Queue[int]" = queue.Queue(maxsize=16)

    items_per_worker = 200
    rounds = 500
    res = [0, 0]

    def producer() -> None:
        for k in range(1, items_per_worker + 1):
            ch_in1.put(k)
            ch_in2.put(k + 10000)
        ch_in1.put(-1)
        ch_in2.put(-1)

    def worker(q_in: "queue.Queue[int]", q_out: "queue.Queue[int]") -> None:
        while True:
            v = q_in.get()
            if v < 0:
                q_out.put(-1)
                break
            q_out.put(work_hash(v, rounds))

    def consumer() -> None:
        total_acc = 0
        n = 0
        while True:
            a = ch_out1.get()
            b = ch_out2.get()
            if a < 0 or b < 0:
                break
            total_acc = (total_acc * 31 + a + b) % 1000000007
            n += 2
        res[0] = n
        res[1] = total_acc

    threads = [
        threading.Thread(target=producer),
        threading.Thread(target=worker, args=(ch_in1, ch_out1)),
        threading.Thread(target=worker, args=(ch_in2, ch_out2)),
        threading.Thread(target=consumer),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    print(res[0])
    print(res[1])


if __name__ == "__main__":
    main()
