// solve.cpp
#include <png.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

constexpr size_t MSG_LEN = 892;

struct ImageData {
    uint32_t width = 0;
    uint32_t height = 0;
    int orig_color_type = 0;
    int orig_bit_depth = 0;
    int orig_channels = 0;
    int channels = 0;
    size_t rowbytes = 0;
    std::vector<uint8_t> raw;
};

const char* color_type_name(int ct) {
    switch (ct) {
        case PNG_COLOR_TYPE_GRAY:       return "GRAY (L)";
        case PNG_COLOR_TYPE_RGB:        return "RGB";
        case PNG_COLOR_TYPE_PALETTE:    return "PALETTE";
        case PNG_COLOR_TYPE_GRAY_ALPHA: return "GRAY_ALPHA (LA)";
        case PNG_COLOR_TYPE_RGB_ALPHA:  return "RGB_ALPHA (RGBA)";
        default:                        return "UNKNOWN";
    }
}

bool load_png(const std::string& path, ImageData& out) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) {
        std::cerr << "[-] Failed to open file: " << path << "\n";
        return false;
    }

    png_byte sig[8];
    if (std::fread(sig, 1, 8, fp) != 8 || png_sig_cmp(sig, 0, 8) != 0) {
        std::cerr << "[-] Not a valid PNG file: " << path << "\n";
        std::fclose(fp);
        return false;
    }

    png_structp png = png_create_read_struct(PNG_LIBPNG_VER_STRING, nullptr, nullptr, nullptr);
    if (!png) {
        std::fclose(fp);
        return false;
    }

    png_infop info = png_create_info_struct(png);
    if (!info) {
        png_destroy_read_struct(&png, nullptr, nullptr);
        std::fclose(fp);
        return false;
    }

    std::vector<png_bytep> row_ptrs;

    if (setjmp(png_jmpbuf(png))) {
        std::cerr << "[-] libpng error while reading: " << path << "\n";
        png_destroy_read_struct(&png, &info, nullptr);
        std::fclose(fp);
        return false;
    }

    png_init_io(png, fp);
    png_set_sig_bytes(png, 8);
    png_read_info(png, info);

    out.width = png_get_image_width(png, info);
    out.height = png_get_image_height(png, info);
    out.orig_color_type = png_get_color_type(png, info);
    out.orig_bit_depth = png_get_bit_depth(png, info);
    out.orig_channels = png_get_channels(png, info);

    if (out.orig_color_type == PNG_COLOR_TYPE_PALETTE) {
        png_set_palette_to_rgb(png);
    }
    if (out.orig_color_type == PNG_COLOR_TYPE_GRAY && out.orig_bit_depth < 8) {
        png_set_expand_gray_1_2_4_to_8(png);
    }
    if (out.orig_bit_depth == 16) {
        std::cout << "[!] Warning: 16-bit PNG detected, stripping to 8-bit.\n";
        png_set_strip_16(png);
    }

    png_set_interlace_handling(png);
    png_read_update_info(png, info);

    out.channels = png_get_channels(png, info);
    out.rowbytes = png_get_rowbytes(png, info);
    out.raw.resize(static_cast<size_t>(out.height) * out.rowbytes);

    row_ptrs.resize(out.height);
    for (uint32_t y = 0; y < out.height; ++y) {
        row_ptrs[y] = out.raw.data() + static_cast<size_t>(y) * out.rowbytes;
    }

    png_read_image(png, row_ptrs.data());
    png_destroy_read_struct(&png, &info, nullptr);
    std::fclose(fp);
    return true;
}

std::vector<uint8_t> extract_channel(const ImageData& img, int ch_idx) {
    std::vector<uint8_t> data;
    data.reserve(static_cast<size_t>(img.width) * img.height);
    for (uint32_t y = 0; y < img.height; ++y) {
        size_t row = static_cast<size_t>(y) * img.rowbytes;
        for (uint32_t x = 0; x < img.width; ++x) {
            data.push_back(img.raw[row + static_cast<size_t>(x) * img.channels + ch_idx]);
        }
    }
    return data;
}

std::vector<int> get_digits(const std::vector<uint8_t>& vals, uint32_t width, uint32_t height,
                            int weight_mode, bool skip_odd_end = true) {
    std::vector<int> digits;
    digits.reserve((static_cast<size_t>(width) * height) / 2);

    if (skip_odd_end && (width % 2 == 1)) {
        for (uint32_t y = 0; y < height; ++y) {
            size_t row = static_cast<size_t>(y) * width;
            for (uint32_t x = 0; x + 1 < width; x += 2) {
                int g1 = vals[row + x];
                int g2 = vals[row + x + 1];
                int d = (weight_mode == 1) ? ((g1 + 2 * g2) % 5) : ((2 * g1 + g2) % 5);
                digits.push_back(d);
            }
        }
    } else {
        for (size_t i = 0; i + 1 < vals.size(); i += 2) {
            int g1 = vals[i];
            int g2 = vals[i + 1];
            int d = (weight_mode == 1) ? ((g1 + 2 * g2) % 5) : ((2 * g1 + g2) % 5);
            digits.push_back(d);
        }
    }
    return digits;
}

bool base5_to_bytes(const std::vector<int>& digits, size_t count, bool reversed,
                    size_t out_len, bool big_endian, std::vector<uint8_t>& out) {
    std::vector<uint8_t> buf(out_len, 0);
    size_t used = 1;

    for (size_t i = 0; i < count; ++i) {
        int carry = reversed ? digits[count - 1 - i] : digits[i];
        for (size_t j = 0; j < used; ++j) {
            int val = static_cast<int>(buf[j]) * 5 + carry;
            buf[j] = static_cast<uint8_t>(val & 0xFF);
            carry = val >> 8;
        }
        while (carry > 0) {
            if (used >= out_len) return false;
            buf[used++] = static_cast<uint8_t>(carry & 0xFF);
            carry >>= 8;
        }
    }

    if (big_endian) {
        out.resize(out_len);
        for (size_t i = 0; i < out_len; ++i) {
            out[i] = buf[out_len - 1 - i];
        }
    } else {
        out = std::move(buf);
    }
    return true;
}

double printable_ratio(const std::vector<uint8_t>& data) {
    if (data.empty()) return 0.0;
    size_t ok = 0;
    for (uint8_t b : data) {
        if ((b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13) {
            ++ok;
        }
    }
    return static_cast<double>(ok) / static_cast<double>(data.size());
}

std::string format_preview(const std::vector<uint8_t>& data, size_t limit = 50) {
    size_t n = std::min(limit, data.size());
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        uint8_t b = data[i];
        if (b >= 32 && b <= 126) {
            s.push_back(static_cast<char>(b));
        } else {
            char hex[5];
            std::snprintf(hex, sizeof(hex), "\\x%02x", b);
            s += hex;
        }
    }
    return s;
}

void try_decode(const std::string& name, const std::vector<int>& digits) {
    std::vector<std::pair<std::string, std::vector<uint8_t>>> results;

    // 1) 4 base-5 digits per byte (MSB-first & LSB-first)
    if (digits.size() >= MSG_LEN * 4) {
        std::vector<uint8_t> msb, lsb;
        msb.reserve(MSG_LEN);
        lsb.reserve(MSG_LEN);
        bool msb_ok = true, lsb_ok = true;

        for (size_t i = 0; i < MSG_LEN; ++i) {
            int d0 = digits[i * 4];
            int d1 = digits[i * 4 + 1];
            int d2 = digits[i * 4 + 2];
            int d3 = digits[i * 4 + 3];
            int vm = d0 * 125 + d1 * 25 + d2 * 5 + d3;
            int vl = d0 + d1 * 5 + d2 * 25 + d3 * 125;
            if (vm < 256) msb.push_back(static_cast<uint8_t>(vm));
            else msb_ok = false;
            if (vl < 256) lsb.push_back(static_cast<uint8_t>(vl));
            else lsb_ok = false;
        }
        if (msb_ok) results.emplace_back(name + " | 4d/byte MSB", std::move(msb));
        if (lsb_ok) results.emplace_back(name + " | 4d/byte LSB", std::move(lsb));
    }

    // 2) 3 base-5 digits per ASCII char (max value = 124)
    if (digits.size() >= MSG_LEN * 3) {
        std::vector<uint8_t> msb, lsb;
        msb.reserve(MSG_LEN);
        lsb.reserve(MSG_LEN);

        for (size_t i = 0; i < MSG_LEN; ++i) {
            int d0 = digits[i * 3];
            int d1 = digits[i * 3 + 1];
            int d2 = digits[i * 3 + 2];
            msb.push_back(static_cast<uint8_t>(d0 * 25 + d1 * 5 + d2));
            lsb.push_back(static_cast<uint8_t>(d0 + d1 * 5 + d2 * 25));
        }
        results.emplace_back(name + " | 3d/byte MSB", std::move(msb));
        results.emplace_back(name + " | 3d/byte LSB", std::move(lsb));
    }

    // 3) Whole message as single base-5 integer
    const size_t n_digits = static_cast<size_t>(
        std::ceil(static_cast<double>(MSG_LEN) * 8.0 / std::log2(5.0))
    );  // 3074 digits
    for (int delta : {-1, 0, 1}) {
        size_t nd = static_cast<size_t>(static_cast<int>(n_digits) + delta);
        if (digits.size() >= nd) {
            std::vector<uint8_t> buf;
            if (base5_to_bytes(digits, nd, false, MSG_LEN, true, buf)) {
                results.emplace_back(name + " | full-base5 (" + std::to_string(nd) + "d) big", buf);
            }
            if (base5_to_bytes(digits, nd, false, MSG_LEN, false, buf)) {
                results.emplace_back(name + " | full-base5 (" + std::to_string(nd) + "d) little", buf);
            }
            if (base5_to_bytes(digits, nd, true, MSG_LEN, true, buf)) {
                results.emplace_back(name + " | full-base5-rev (" + std::to_string(nd) + "d) big", buf);
            }
        }
    }

    // 4) Block encoding: K base-5 digits -> L bits
    const std::vector<std::pair<int, int>> blocks = {
        {1, 2}, {2, 4}, {3, 6}, {4, 8}, {4, 9}, {5, 11}, {6, 13}, {7, 16}
    };
    const size_t total_bits = MSG_LEN * 8;
    for (const auto& [K, L] : blocks) {
        size_t needed_groups = (total_bits + static_cast<size_t>(L) - 1) / static_cast<size_t>(L);
        if (digits.size() >= needed_groups * static_cast<size_t>(K)) {
            std::string bitstr;
            bitstr.reserve(needed_groups * static_cast<size_t>(L));
            bool valid = true;

            for (size_t g = 0; g < needed_groups; ++g) {
                uint32_t v = 0;
                for (int k = 0; k < K; ++k) {
                    v = v * 5u + static_cast<uint32_t>(digits[g * static_cast<size_t>(K) + static_cast<size_t>(k)]);
                }
                if (v >= (1u << L)) {
                    valid = false;
                    break;
                }
                for (int b = L - 1; b >= 0; --b) {
                    bitstr.push_back(((v >> b) & 1u) ? '1' : '0');
                }
            }

            if (valid) {
                std::vector<uint8_t> data;
                data.reserve(MSG_LEN);
                for (size_t i = 0; i < total_bits; i += 8) {
                    uint8_t byte_val = 0;
                    for (int b = 0; b < 8; ++b) {
                        byte_val = static_cast<uint8_t>((byte_val << 1) | (bitstr[i + b] - '0'));
                    }
                    data.push_back(byte_val);
                }
                results.emplace_back(
                    name + " | block K=" + std::to_string(K) + "->L=" + std::to_string(L) + "b MSB",
                    std::move(data)
                );
            }
        }
    }

    double best_ratio = -1.0;
    std::string best_label;
    const std::vector<uint8_t>* best_data = nullptr;
    bool hit = false;

    for (const auto& [label, data] : results) {
        double r = printable_ratio(data);
        if (r > best_ratio) {
            best_ratio = r;
            best_label = label;
            best_data = &data;
        }
        if (r >= 0.70) {
            hit = true;
            std::cout << "\n[+] HIT (" << std::fixed << std::setprecision(1) << (r * 100.0)
                      << "% printable) => " << label << "\n";
            std::cout.write(reinterpret_cast<const char*>(data.data()),
                            static_cast<std::streamsize>(data.size()));
            std::cout << "\n";
        }
    }

    if (!hit && best_data != nullptr) {
        std::cout << "    (best below threshold: " << std::fixed << std::setprecision(1)
                  << (best_ratio * 100.0) << "% => " << best_label
                  << " | preview: \"" << format_preview(*best_data, 50) << "\")\n";
    }
}

int main(int argc, char* argv[]) {
    std::string img_path = (argc > 1) ? argv[1] : "ch26.png";

    ImageData img;
    if (!load_png(img_path, img)) {
        return 1;
    }

    std::cout << "[*] Mode: " << color_type_name(img.orig_color_type)
              << ", Bit depth: " << img.orig_bit_depth
              << ", Channels: " << img.orig_channels
              << ", Size: " << img.width << "x" << img.height
              << " (total pixels: " << static_cast<size_t>(img.width) * img.height << ")\n";

    std::vector<std::pair<std::string, std::vector<uint8_t>>> channels;

    if (img.channels == 1) {
        channels.emplace_back("L", extract_channel(img, 0));
    } else if (img.channels == 2) {
        channels.emplace_back("L", extract_channel(img, 0));
    } else {
        auto r = extract_channel(img, 0);
        auto g = extract_channel(img, 1);
        auto b = extract_channel(img, 2);
        bool same_rgb = (r == g && g == b);
        std::cout << "[*] All pixels R==G==B: " << (same_rgb ? "true" : "false") << "\n";
        if (same_rgb) {
            channels.emplace_back("L_from_R", std::move(r));
        } else {
            channels.emplace_back("R", std::move(r));
            channels.emplace_back("G", std::move(g));
            channels.emplace_back("B", std::move(b));
        }
    }

    for (const auto& [ch_name, vals] : channels) {
        for (int wm : {1, 2}) {
            auto digs = get_digits(vals, img.width, img.height, wm, true);
            std::string label = ch_name + ", " + (wm == 1 ? "(g1+2g2)%5" : "(2g1+g2)%5");

            std::cout << "[*] " << label << " | first 16: [";
            size_t show = std::min<size_t>(16, digs.size());
            for (size_t i = 0; i < show; ++i) {
                if (i > 0) std::cout << ", ";
                std::cout << digs[i];
            }
            std::cout << "] | counts[:4000]: {";
            std::array<size_t, 5> counts{};
            size_t sample_n = std::min<size_t>(4000, digs.size());
            for (size_t i = 0; i < sample_n; ++i) {
                if (digs[i] >= 0 && digs[i] < 5) ++counts[digs[i]];
            }
            for (int d = 0; d < 5; ++d) {
                if (d > 0) std::cout << ", ";
                std::cout << d << ": " << counts[d];
            }
            std::cout << "}\n";

            try_decode(label, digs);
        }
    }

    return 0;
}
