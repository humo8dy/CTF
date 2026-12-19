#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <string>
#include <vector>

namespace {

bool read_file(const std::filesystem::path& path, std::string& contents) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        std::cerr << "Error: could not open input file: " << path << '\n';
        return false;
    }

    contents.assign(std::istreambuf_iterator<char>(input),
                    std::istreambuf_iterator<char>());
    if (input.bad()) {
        std::cerr << "Error: failed while reading input file: " << path << '\n';
        return false;
    }
    return true;
}

int base64_value(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}

bool decode_base64(const std::string& encoded, std::string& decoded) {
    decoded.clear();

    // A standard Base64 string must contain complete four-character groups.
    if (encoded.empty() || encoded.size() % 4 != 0) {
        return false;
    }

    decoded.reserve((encoded.size() / 4) * 3);

    for (std::size_t i = 0; i < encoded.size(); i += 4) {
        const bool final_group = (i + 4 == encoded.size());
        const unsigned char c0 = static_cast<unsigned char>(encoded[i]);
        const unsigned char c1 = static_cast<unsigned char>(encoded[i + 1]);
        const unsigned char c2 = static_cast<unsigned char>(encoded[i + 2]);
        const unsigned char c3 = static_cast<unsigned char>(encoded[i + 3]);

        const int v0 = base64_value(c0);
        const int v1 = base64_value(c1);
        if (v0 < 0 || v1 < 0) return false;

        if (c2 == '=') {
            if (!final_group || c3 != '=') return false;
            decoded.push_back(static_cast<char>((v0 << 2) | (v1 >> 4)));
            continue;
        }

        const int v2 = base64_value(c2);
        if (v2 < 0) return false;
        decoded.push_back(static_cast<char>((v0 << 2) | (v1 >> 4)));

        if (c3 == '=') {
            if (!final_group) return false;
            decoded.push_back(static_cast<char>((v1 << 4) | (v2 >> 2)));
            continue;
        }

        const int v3 = base64_value(c3);
        if (v3 < 0) return false;
        decoded.push_back(static_cast<char>((v1 << 4) | (v2 >> 2)));
        decoded.push_back(static_cast<char>((v2 << 6) | v3));
    }

    return true;
}

bool begins_with_php(const std::string& source) {
    std::size_t pos = 0;
    while (pos < source.size() &&
           std::isspace(static_cast<unsigned char>(source[pos]))) {
        ++pos;
    }
    return source.compare(pos, 5, "<?php") == 0;
}

bool extract_php_source(const std::string& response, std::string& source) {
    // Match long, contiguous Base64 values in the saved HTML response.
    static const std::regex base64_pattern("[A-Za-z0-9+/]{100,}={0,2}");

    for (std::sregex_iterator it(response.begin(), response.end(), base64_pattern), end;
         it != end; ++it) {
        std::string candidate = it->str();
        std::string decoded;
        if (decode_base64(candidate, decoded) && begins_with_php(decoded)) {
            source = std::move(decoded);
            return true;
        }
    }
    return false;
}

bool redact_flag_assignment(std::string& source) {
    // Redact a PHP assignment such as: $flag = 'value';
    // The expression is line-based to avoid consuming surrounding PHP code.
    static const std::regex flag_pattern(
        "(^[\\t ]*\\$flag[\\t ]*=[\\t ]*)(?:'[^']*'|\\\"[^\\\"]*\\\")([\\t ]*;)",
        std::regex_constants::ECMAScript | std::regex_constants::multiline);

    const std::string redacted = std::regex_replace(
        source, flag_pattern, "$1'[REDACTED]'$2",
        std::regex_constants::format_first_only);

    const bool replaced = (redacted != source);
    source = redacted;
    return replaced;
}

void print_usage(const char* program) {
    std::cout << "Usage: " << program << " <response.html> [-o output.php]\n"
              << "Decode a Base64 PHP source value from an XXE response and redact $flag.\n"
              << "Default output: index.php.redacted\n";
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc == 2 && (std::string(argv[1]) == "-h" ||
                      std::string(argv[1]) == "--help")) {
        print_usage(argv[0]);
        return 0;
    }
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const std::filesystem::path response_path = argv[1];
    std::filesystem::path output_path = "index.php.redacted";

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "-o" || arg == "--output") {
            if (i + 1 >= argc) {
                std::cerr << "Error: " << arg << " requires an output path.\n";
                return 1;
            }
            output_path = argv[++i];
            continue;
        }
        std::cerr << "Error: unknown argument: " << arg << '\n';
        print_usage(argv[0]);
        return 1;
    }

    std::string response;
    if (!read_file(response_path, response)) return 1;

    std::string source;
    if (!extract_php_source(response, source)) {
        std::cerr << "Error: no Base64 value decoding to PHP source was found.\n"
                  << "Check that the saved response contains the XXE output.\n";
        return 1;
    }

    const std::size_t decoded_size = source.size();
    const bool flag_was_redacted = redact_flag_assignment(source);
    if (!flag_was_redacted) {
        std::cerr << "Warning: no '$flag = ...;' assignment was found to redact.\n";
    }

    std::ofstream output(output_path, std::ios::binary);
    if (!output) {
        std::cerr << "Error: could not open output file: " << output_path << '\n';
        return 1;
    }
    output.write(source.data(), static_cast<std::streamsize>(source.size()));
    if (!output) {
        std::cerr << "Error: failed while writing output file: " << output_path << '\n';
        return 1;
    }

    std::cout << "Decoded " << decoded_size << " bytes of source code.\n"
              << "Saved redacted source to: " << output_path.string() << '\n';
    if (flag_was_redacted) {
        std::cout << "The $flag assignment was redacted in the output.\n";
    }

    return 0;
}
