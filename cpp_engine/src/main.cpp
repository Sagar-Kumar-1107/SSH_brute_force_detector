#include "ssh_parser.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>

int main(int argc, char* argv[]) {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    std::optional<int> default_year;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--year" && i + 1 < argc) {
            try {
                default_year = std::stoi(argv[++i]);
            } catch (const std::exception&) {
                std::cerr << "Invalid --year value\n";
                return 1;
            }
        } else {
            std::cerr << "Usage: " << argv[0] << " [--year YYYY]\n";
            return 1;
        }
    }

    std::string line;
    while (std::getline(std::cin, line)) {
        ssh_detector::SshEvent event = ssh_detector::parse_line(line, default_year);
        std::cout << event.to_json() << '\n';
    }

    return 0;
}
