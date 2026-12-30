#include "api/http_server.hpp"
#include "core/owner_vault.hpp"
#include "core/protection_engine.hpp"
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    int port = 8080;
    std::string frontend_dir = "frontend";
    std::string data_file = "data/scan_history.json";
    std::string vault_file = "data/owner_vault.json";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--port" && i + 1 < argc) {
            try {
                int parsed = std::stoi(argv[++i]);
                if (parsed >= 1 && parsed <= 65535) port = parsed;
            } catch (...) {
                std::cerr << "Invalid port value; using default 8080.\n";
            }
        } else if (arg == "--frontend" && i + 1 < argc) {
            frontend_dir = argv[++i];
        } else if (arg == "--data" && i + 1 < argc) {
            data_file = argv[++i];
        } else if (arg == "--vault" && i + 1 < argc) {
            vault_file = argv[++i];
        }
    }

    pdg::HistoryStore history(data_file);
    pdg::OwnerAuthService owner_auth(vault_file);
    const std::string admin_token = owner_auth.consume_startup_admin_token();

    std::cout << "=== Personal Data Guardian Owner-Only Auth (Dev Mode) ===\n";
    std::cout << "Seeded Demo Accounts:\n";
    std::cout << "  - Alice Verma : phone=+919876543210 | email=alice.verma@example.com | handle=@user_a_insta\n";
    std::cout << "  - Rohan Mehta : phone=+919876543211 | email=rohan.mehta@example.com | handle=@victim_insta\n";
    std::cout << "  - Priya Nair  : phone=+919876543212 | email=priya.nair@example.com  | handle=@priya_nair_art\n";
    std::cout << "Admin Approvals URL: http://localhost:" << port << "/admin/approvals\n";
    std::cout << "Admin Access Token (set ADMIN_TOKEN env to override): " << admin_token << "\n";
    std::cout << "=========================================================\n";

    pdg::HttpServer server(port, frontend_dir, history, owner_auth);

    if (!server.start()) {
        std::cerr << "Failed to start Personal Data Guardian server.\n";
        return 1;
    }
    return 0;
}
