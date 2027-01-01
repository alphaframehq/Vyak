use std::sync::mpsc;
use std::thread;

fn work_hash(seed: i64, rounds: i64) -> i64 {
    let mut h: i64 = (seed * 131 + 17) % 1000000007;
    for _ in 0..rounds {
        h = (h * 1103515245 + 12345) % 1000000007;
    }
    h
}

fn run_worker(rx: mpsc::Receiver<i64>, tx: mpsc::SyncSender<i64>, rounds: i64) -> i64 {
    let mut processed = 0;
    while let Ok(v) = rx.recv() {
        if v < 0 {
            let _ = tx.send(-1);
            break;
        }
        let out = work_hash(v, rounds);
        let _ = tx.send(out);
        processed += 1;
    }
    processed
}

fn main() {
    let (tx_in1, rx_in1) = mpsc::sync_channel::<i64>(16);
    let (tx_in2, rx_in2) = mpsc::sync_channel::<i64>(16);
    let (tx_out1, rx_out1) = mpsc::sync_channel::<i64>(16);
    let (tx_out2, rx_out2) = mpsc::sync_channel::<i64>(16);

    let items_per_worker: i64 = 200;
    let rounds: i64 = 500;

    let tp = thread::spawn(move || {
        for k in 1..=items_per_worker {
            tx_in1.send(k).unwrap();
            tx_in2.send(k + 10000).unwrap();
        }
        tx_in1.send(-1).unwrap();
        tx_in2.send(-1).unwrap();
        items_per_worker
    });
    let t1 = thread::spawn(move || run_worker(rx_in1, tx_out1, rounds));
    let t2 = thread::spawn(move || run_worker(rx_in2, tx_out2, rounds));
    let tc = thread::spawn(move || {
        let mut total_acc: i64 = 0;
        let mut n: i64 = 0;
        loop {
            let a = rx_out1.recv().unwrap();
            let b = rx_out2.recv().unwrap();
            if a < 0 || b < 0 {
                break;
            }
            total_acc = (total_acc * 31 + a + b) % 1000000007;
            n += 2;
        }
        (n, total_acc)
    });

    let _ = tp.join().unwrap();
    let _ = t1.join().unwrap();
    let _ = t2.join().unwrap();
    let (final_count, final_checksum) = tc.join().unwrap();
    println!("{final_count}");
    println!("{final_checksum}");
}
