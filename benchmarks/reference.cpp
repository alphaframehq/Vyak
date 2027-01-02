// Compile each case as a standalone program, e.g. -DVYAK_CASE=6.
// Only case 7 needs the JsonCpp headers and library.
#include <cstdint>
#include <iostream>

using Int = std::int64_t;
constexpr Int mod = 1'000'000'007;

#if VYAK_CASE == 1 || VYAK_CASE == 6

#include <vector>

int main() {
    constexpr Int limit = VYAK_CASE == 1 ? 20'000 : 1'000'000;
    std::vector<Int> flags(limit + 1, 1);
    flags[0] = flags[1] = 0;
    for (Int p = 2; p * p <= limit; ++p) {
        if (flags[p]) {
            for (Int m = p * p; m <= limit; m += p) flags[m] = 0;
        }
    }
    Int count = 0, checksum = 0;
    for (Int k = 2; k <= limit; ++k) {
        if (flags[k]) {
            ++count;
            checksum = (checksum * 131 + k) % mod;
        }
    }
    std::cout << count << '\n' << checksum << '\n';
}

#elif VYAK_CASE == 2

Int fib(Int n) {
    return n <= 1 ? n : fib(n - 1) + fib(n - 2);
}

int main() {
    std::cout << fib(26) << '\n';
}

#elif VYAK_CASE == 3

#include <string>

int main() {
    const std::string raw = "  vyak-panini::αβγ::utf8  ";
    Int hits = 0, checksum = 0;
    for (int i = 0; i < 400; ++i) {
        const auto first = raw.find_first_not_of(' ');
        auto line = raw.substr(first, raw.find_last_not_of(' ') - first + 1);
        line.replace(line.find("utf8"), 4, "wasm32");
        line += "::step";
        if (line.find("wasm32") != std::string::npos) ++hits;
        for (unsigned char c : line) checksum = (checksum * 31 + c) % mod;
    }
    std::cout << hits << '\n' << checksum << '\n';
}

#elif VYAK_CASE == 4

#include <array>
#include <cstdlib>

Int clamp_step(Int input) {
    if (input < 0) std::abort();
    const auto out = input % 97 + 1;
    if (out < 1) std::abort();
    return out;
}

int main() {
    constexpr std::array<Int, 8> values{11, 23, 37, 41, 53, 67, 79, 97};
    Int acc = 1;
    for (int i = 0; i < 50'000; ++i) {
        const Int off = values[0] + values[3] + values[7];
        const Int v = (acc * 17 + off) % 1'000'003;
        acc = (v + (v >= 0 ? clamp_step(v) : 0) + values[5]) % mod;
    }
    std::cout << acc << '\n';
}

#elif VYAK_CASE == 5

int main() {
    std::cout << "42\n";
}

#elif VYAK_CASE == 7

#include <json/json.h>
#include <memory>
#include <stdexcept>
#include <string>

int main() {
    const std::string input = R"({"zeta":99,"nested":{"b":2,"a":"alpha"},"role":"karana","alpha":1,"meta":{"k":7,"id":"vk-01"}})";
    Json::CharReaderBuilder factory;
    factory["collectComments"] = false;
    factory["failIfExtra"] = true;
    std::unique_ptr<Json::CharReader> reader(factory.newCharReader());
    auto parse = [&](const std::string& s) {
        Json::Value obj;
        std::string errors;
        if (!reader->parse(s.data(), s.data() + s.size(), &obj, &errors)) {
            throw std::runtime_error(errors);
        }
        return obj;
    };
    Json::StreamWriterBuilder writer;
    writer["indentation"] = "";
    Int bytes = 0, checksum = 0;
    for (Int i = 0; i < 10'000; ++i) {
        const auto canonical = Json::writeString(writer, parse(input));
        // Vyak takes the document string as input to each lookup.
        const auto role = parse(canonical)["role"].asString();
        const auto zeta = parse(canonical)["zeta"].asString();
        if (i == 0) {
            constexpr auto expected = R"({"alpha":1,"meta":{"id":"vk-01","k":7},"nested":{"a":"alpha","b":2},"role":"karana","zeta":99})";
            if (canonical != expected || role != "karana" || zeta != "99") return 2;
        }
        bytes += static_cast<Int>(canonical.size());
        checksum = (checksum * 131 + static_cast<Int>(role.size() + zeta.size()) + i) % mod;
    }
    std::cout << bytes << '\n' << checksum << '\n';
}

#elif VYAK_CASE == 8

#include <array>
#include <condition_variable>
#include <mutex>
#include <thread>

class Channel {
    std::array<Int, 16> buffer{};
    std::size_t head = 0, n = 0;
    std::mutex mutex;
    std::condition_variable readable, writable;

public:
    void send(Int v) {
        std::unique_lock lock(mutex);
        writable.wait(lock, [&] { return n < buffer.size(); });
        buffer[(head + n) % buffer.size()] = v;
        ++n;
        lock.unlock();
        readable.notify_one();
    }

    Int receive() {
        std::unique_lock lock(mutex);
        readable.wait(lock, [&] { return n != 0; });
        const Int value = buffer[head];
        head = (head + 1) % buffer.size();
        --n;
        lock.unlock();
        writable.notify_one();
        return value;
    }
};

int main() {
    std::array<Channel, 2> input, output;
    Int count = 0, checksum = 0;
    auto work = [&](int id) {
        for (;;) {
            const auto value = input[id].receive();
            if (value < 0) break;
            Int h = (value * 131 + 17) % mod;
            for (int k = 0; k < 500; ++k) h = (h * 1'103'515'245 + 12'345) % mod;
            output[id].send(h);
        }
        output[id].send(-1);
    };
    std::jthread producer([&] {
        for (Int i = 1; i <= 200; ++i) {
            input[0].send(i);
            input[1].send(i + 10'000);
        }
        for (auto& channel : input) channel.send(-1);
    });
    std::jthread worker_a(work, 0), worker_b(work, 1);
    std::jthread consumer([&] {
        for (;;) {
            const Int a = output[0].receive();
            const Int b = output[1].receive();
            if (a < 0 || b < 0) break;
            checksum = (checksum * 31 + a + b) % mod;
            count += 2;
        }
    });
    producer.join();
    worker_a.join();
    worker_b.join();
    consumer.join();
    std::cout << count << '\n' << checksum << '\n';
}

#else
#error "Select a benchmark using -DVYAK_CASE=<1 through 8>"
#endif
