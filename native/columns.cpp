#include <iterator>
#include <array>
#include <cstdint>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#define API extern "C" __declspec(dllexport)
#else
#define API extern "C" __attribute__((visibility("default")))
#endif

namespace {
using Text = std::string_view;
using Byte = unsigned char;
constexpr Byte fallback = 255;
constexpr Text states[] = {"missing", "null", "empty", "multivalue", "number",
                           "unsupported_type", "value", "conflict"};

// Only compact, sorted objects produced by evidence.canonical. Anything outside
// this subset is evaluated by the reference reader, including escaped keys.
struct Cursor {
    Text rest;

    bool take(char c) {
        if (!rest.starts_with(c)) return false;
        rest.remove_prefix(1);
        return true;
    }

    bool quoted(Text& result) {
        if (!take('"')) return false;
        for (size_t i = 0; i < rest.size(); ++i) {
            if (rest[i] == '"') {
                result = rest.substr(0, i);
                rest.remove_prefix(i + 1);
                return true;
            }
            if (static_cast<Byte>(rest[i]) < 32) return false;
            if (rest[i] == '\\') {
                if (++i >= rest.size() || Text(R"("\\/bfnrt)").find(rest[i]) == Text::npos)
                    return false;
            }
        }
        return false;
    }

    bool skip(unsigned depth) {
        if (depth > 32 || rest.empty()) return false;
        Text ignored;
        if (rest.front() == '"') return quoted(ignored);
        if (rest.front() == '{' || rest.front() == '[') {
            bool object = rest.front() == '{';
            char end = object ? '}' : ']';
            rest.remove_prefix(1);
            if (take(end)) return true;
            do {
                if (object && (!quoted(ignored) || !take(':'))) return false;
                if (!skip(depth + 1)) return false;
            } while (take(','));
            return take(end);
        }
        for (Text word : {"null", "true", "false"}) {
            if (rest.starts_with(word)) {
                rest.remove_prefix(word.size());
                return true;
            }
        }
        // Validate JSON number syntax while skipping a value. No numeric
        // conversion or rounding: comparisons still use the reference reader.
        auto digits = [&]() {
            size_t n = rest.find_first_not_of("0123456789");
            if (n == Text::npos) n = rest.size();
            rest.remove_prefix(n);
            return n != 0;
        };
        take('-');
        if (!take('0') && !digits()) return false;
        if (take('.') && !digits()) return false;
        if (take('e') || take('E')) {
            if (!take('+')) take('-');
            if (!digits()) return false;
        }
        return true;
    }

    template<class Visitor>
    bool object(Visitor visit) {
        if (!take('{')) return false;
        if (take('}')) return true;
        Text previous;
        do {
            Text key;
            if (!quoted(key) || key <= previous || key.find('\\') != Text::npos ||
                !take(':') || !visit(key)) return false;
            previous = key;
        } while (take(','));
        return take('}');
    }

    Byte state() {
        Text state;
        if (!object([&](Text key) {
            return key == "state" ? quoted(state) : skip(0);
        })) return fallback;
        for (Byte i = 0; i < std::size(states); ++i)
            if (states[i] == state) return i;
        return fallback;
    }
};
}

API int tk_columns_v1(const char* data, const uint32_t* offsets, uint32_t rows,
                      const char* const* keys, uint32_t width, const char* expected,
                      int operation, uint32_t threads, Byte* out) noexcept {
    if (!rows || rows > 4096 || !threads || threads > 64 || !width || width > 64 ||
        operation < 0 || operation > 2 || (operation && width != 1)) return -1;

    if (!data || !offsets || !keys || !expected || !out || offsets[0] != 0) return -1;
    for (uint32_t i = 0; i < rows; ++i)
        if (offsets[i+1] < offsets[i] || offsets[i+1] > 8388608) return -1;
    for (uint32_t column = 0; column < width; ++column)
        if (!keys[column]) return -1;

    const Text needle(expected);
    std::array<Text, 64> names;
    for (uint32_t column = 0; column < width; ++column)
        names[column] = Text(keys[column]);
    auto scan = [&](uint32_t worker) {
        std::array<char, 8192> scratch;
        const auto end = (worker + 1) * rows / threads;
        for (auto i = worker * rows / threads; i < end; ++i) {
            Cursor cursor{{data + offsets[i], offsets[i+1] - offsets[i]}};
            uint32_t column = 0;
            Byte match = 0;
            bool ok = cursor.object([&](Text key) {
                if (operation) {
                    if (key != names[0]) return cursor.skip(0);
                    Text value;
                    if (!cursor.quoted(value)) return false;
                    if (value.find('\\') != Text::npos) {
                        if (value.size() > scratch.size()) return false;
                        constexpr Text escapes = R"("\\/bfnrt)";
                        constexpr Text decoded = "\"\\/\b\f\n\r\t";
                        size_t length = 0;
                        for (size_t j = 0; j < value.size(); ++j) {
                            if (value[j] == '\\') {
                                if (++j == value.size()) return false;
                                auto pos = escapes.find(value[j]);
                                if (pos == Text::npos) return false;
                                scratch[length++] = decoded[pos];
                            } else {
                                scratch[length++] = value[j];
                            }
                        }
                        value = Text(scratch.data(), length);
                    }
                    match = operation == 1 ? value == needle : value.find(needle) != Text::npos;
                    return true;
                }
                if (column >= width || key != names[column]) return false;
                Byte code = cursor.state();
                if (code == fallback) return false;
                out[column++ * rows + i] = code;
                return true;
            });
            if (!ok || !cursor.rest.empty() || (!operation && column != width))
                out[i] = fallback;
            else if (operation) out[i] = match;
        }
    };
    try {
        std::vector<std::jthread> workers;
        workers.reserve(threads - 1);
        for (uint32_t i = 1; i < threads; ++i) workers.emplace_back(scan, i);
        scan(0);
    } catch (...) {
        return -1;
    }
    return 0;
}
