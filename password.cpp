// auth_system.cpp
// Full-featured Login & Registration System
// - SHA-256 hashing
// - Separate file per user (users/<username>.txt)
// - OOP design
// - Admin panel (list/delete/reset)
// Uses C++17 (std::filesystem)

#include <bits/stdc++.h>
#include <filesystem>
using namespace std;
namespace fs = std::filesystem;

// ------------------ Minimal SHA-256 implementation ------------------
// Public-domain / common small implementation (adapted for single-file)
typedef unsigned char uint8;
typedef unsigned int  uint32;
typedef unsigned long long uint64;

#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

static const uint32 k[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

string sha256(const string &input) {
    // Prepare message
    vector<uint8> data(input.begin(), input.end());
    uint64 bitlen = (uint64)data.size() * 8;

    // append '1' bit and padding
    data.push_back(0x80);
    while ((data.size() % 64) != 56) data.push_back(0x00);

    // append original length in bits big-endian
    for (int i = 7; i >= 0; --i) {
        data.push_back(static_cast<uint8>((bitlen >> (8 * i)) & 0xFF));
    }

    // initial hash values
    uint32 h0 = 0x6a09e667;
    uint32 h1 = 0xbb67ae85;
    uint32 h2 = 0x3c6ef372;
    uint32 h3 = 0xa54ff53a;
    uint32 h4 = 0x510e527f;
    uint32 h5 = 0x9b05688c;
    uint32 h6 = 0x1f83d9ab;
    uint32 h7 = 0x5be0cd19;

    // process each 512-bit chunk
    for (size_t chunk = 0; chunk < data.size(); chunk += 64) {
        uint32 w[64];
        memset(w, 0, sizeof(w));
        for (int i = 0; i < 16; ++i) {
            w[i] = (data[chunk + i*4] << 24) | (data[chunk + i*4 + 1] << 16) |
                   (data[chunk + i*4 + 2] << 8) | (data[chunk + i*4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
        }

        uint32 a = h0, b = h1, c = h2, d = h3;
        uint32 e = h4, f = h5, g = h6, h = h7;

        for (int i = 0; i < 64; ++i) {
            uint32 T1 = h + EP1(e) + CH(e,f,g) + k[i] + w[i];
            uint32 T2 = EP0(a) + MAJ(a,b,c);
            h = g; g = f; f = e; e = d + T1;
            d = c; c = b; b = a; a = T1 + T2;
        }

        h0 += a; h1 += b; h2 += c; h3 += d;
        h4 += e; h5 += f; h6 += g; h7 += h;
    }

    // produce hex string
    std::ostringstream oss;
    auto to_hex = [&](uint32 x) {
        oss << hex << setw(8) << setfill('0') << (x);
    };
    to_hex(h0); to_hex(h1); to_hex(h2); to_hex(h3);
    to_hex(h4); to_hex(h5); to_hex(h6); to_hex(h7);
    return oss.str();
}

#undef ROTRIGHT
#undef CH
#undef MAJ
#undef EP0
#undef EP1
#undef SIG0
#undef SIG1

// ------------------ UserManager class ------------------

class UserManager {
private:
    fs::path users_dir = "users";

    // helper: valid username (no spaces, not empty, simple)
    bool validUsername(const string &u) {
        if (u.empty() || u.size() > 32) return false;
        for (char c : u) if (isspace((unsigned char)c)) return false;
        return true;
    }

    fs::path userFile(const string &username) {
        return users_dir / (username + ".txt");
    }

    bool userFileExists(const string &username) {
        return fs::exists(userFile(username));
    }

    // store hashed password and created timestamp
    void writeUserFile(const string &username, const string &hashed) {
        ofstream out(userFile(username));
        out << "username:" << username << "\n";
        out << "password_hash:" << hashed << "\n";
        out << "created:" << time(nullptr) << "\n";
        out.close();
    }

    string readHashFromFile(const string &username) {
        ifstream in(userFile(username));
        if (!in) return "";
        string line;
        while (getline(in, line)) {
            if (line.rfind("password_hash:", 0) == 0) {
                return line.substr(string("password_hash:").size());
            }
        }
        return "";
    }

public:
    UserManager() {
        // ensure users directory exists
        if (!fs::exists(users_dir)) {
            fs::create_directories(users_dir);
        }

        // Ensure admin exists; if not, create with default password admin123
        if (!userFileExists("admin")) {
            string defaultPass = "admin123";
            string hashed = sha256(defaultPass);
            writeUserFile("admin", hashed);
            cerr << "[NOTICE] Admin account created with default password 'admin123'. Change it ASAP.\n";
        }
    }

    bool registerUser() {
        string username, password;
        cout << "Choose username: ";
        cin >> username;
        if (!validUsername(username)) {
            cout << "❌ Invalid username. No spaces, length 1-32.\n";
            return false;
        }
        if (userFileExists(username)) {
            cout << "❌ Username already exists. Choose a different one.\n";
            return false;
        }
        cout << "Choose password: ";
        cin >> password;
        if (password.size() < 4) {
            cout << "❌ Password too short (min 4 chars).\n";
            return false;
        }
        string hashed = sha256(password);
        writeUserFile(username, hashed);
        cout << "✅ Registered user '" << username << "' successfully.\n";
        return true;
    }

    bool loginUser(string &loggedInUser) {
        string username, password;
        cout << "Username: ";
        cin >> username;
        cout << "Password: ";
        cin >> password;

        if (!userFileExists(username)) {
            cout << "❌ No such user.\n";
            return false;
        }
        string storedHash = readHashFromFile(username);
        if (storedHash.empty()) {
            cout << "❌ Corrupt user file.\n";
            return false;
        }
        string hashed = sha256(password);
        if (hashed == storedHash) {
            cout << "✅ Login successful. Welcome, " << username << "!\n";
            loggedInUser = username;
            return true;
        } else {
            cout << "❌ Incorrect password.\n";
            return false;
        }
    }

    void changePassword(const string &username) {
        if (!userFileExists(username)) {
            cout << "❌ No such user.\n";
            return;
        }
        string oldpass, newpass;
        cout << "Enter current password: ";
        cin >> oldpass;
        string storedHash = readHashFromFile(username);
        if (sha256(oldpass) != storedHash) {
            cout << "❌ Current password mismatch.\n";
            return;
        }
        cout << "Enter new password: ";
        cin >> newpass;
        if (newpass.size() < 4) {
            cout << "❌ New password too short.\n";
            return;
        }
        writeUserFile(username, sha256(newpass));
        cout << "✅ Password changed for " << username << ".\n";
    }

    // Admin-only actions
    void adminPanel() {
        cout << "---- ADMIN PANEL ----\n";
        while (true) {
            cout << "1. List users\n2. Delete user\n3. Force reset user password\n4. Exit admin panel\nChoose: ";
            int ch; cin >> ch;
            if (ch == 1) {
                cout << "--- Users ---\n";
                for (auto &p : fs::directory_iterator(users_dir)) {
                    string fname = p.path().stem().string();
                    cout << fname << "\n";
                }
                cout << "-------------\n";
            } else if (ch == 2) {
                string target;
                cout << "Enter username to delete: ";
                cin >> target;
                if (target == "admin") {
                    cout << "❌ Cannot delete admin.\n";
                    continue;
                }
                if (userFileExists(target)) {
                    fs::remove(userFile(target));
                    cout << "✅ Deleted user " << target << ".\n";
                } else cout << "❌ No such user.\n";
            } else if (ch == 3) {
                string target, newpass;
                cout << "Enter username to reset: ";
                cin >> target;
                if (!userFileExists(target)) { cout << "❌ No such user.\n"; continue; }
                cout << "Enter new temporary password: ";
                cin >> newpass;
                writeUserFile(target, sha256(newpass));
                cout << "✅ Password for " << target << " reset.\n";
            } else break;
        }
    }
};

// ------------------ main menu / flow ------------------

int main() {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    UserManager mgr;
    while (true) {
        cout << "\n===== Login & Registration System =====\n";
        cout << "1. Register\n2. Login\n3. Exit\nChoose: ";
        int choice; cin >> choice;
        if (choice == 1) {
            mgr.registerUser();
        } else if (choice == 2) {
            string user;
            if (mgr.loginUser(user)) {
                if (user == "admin") {
                    // Admin must re-authenticate? Already logged in by credentials
                    mgr.adminPanel();
                } else {
                    // Simple user menu
                    cout << "1. Change password\n2. Logout\nChoose: ";
                    int uchoice; cin >> uchoice;
                    if (uchoice == 1) mgr.changePassword(user);
                }
            }
        } else if (choice == 3) {
            cout << "Bye!\n";
            break;
        } else {
            cout << "Invalid choice.\n";
        }
    }

    return 0;
}
