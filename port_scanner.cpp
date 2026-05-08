/*
 * PORT SCANNER - C++ Network Security Tool
 * Scans network ports to find open services
 * Compile: g++ -o port_scanner port_scanner.cpp
 * Run: ./port_scanner <ip_address> [start_port] [end_port]
 */

#include <iostream>
#include <string>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <chrono>
#include <vector>

using namespace std;

// ============================================
// CONSTANTS
// ============================================

const int TIMEOUT_SECONDS = 1;      // Timeout per port
const int MAX_PORTS = 65535;        // Maximum port number

// ============================================
// PORT SCANNER CLASS
// ============================================

class PortScanner {
private:
    string target_ip;
    int start_port;
    int end_port;
    vector<int> open_ports;
    
    // Get service name for well-known ports
    string getServiceName(int port) {
        switch(port) {
            case 20: return "FTP-data";
            case 21: return "FTP";
            case 22: return "SSH";
            case 23: return "Telnet";
            case 25: return "SMTP";
            case 53: return "DNS";
            case 80: return "HTTP";
            case 110: return "POP3";
            case 111: return "RPC";
            case 135: return "RPC";
            case 139: return "NetBIOS";
            case 143: return "IMAP";
            case 443: return "HTTPS";
            case 445: return "SMB";
            case 993: return "IMAPS";
            case 995: return "POP3S";
            case 1433: return "MSSQL";
            case 3306: return "MySQL";
            case 3389: return "RDP";
            case 5432: return "PostgreSQL";
            case 6379: return "Redis";
            case 8080: return "HTTP-Alt";
            case 8443: return "HTTPS-Alt";
            case 27017: return "MongoDB";
            default: return "unknown";
        }
    }
    
    // Check if a single port is open
    bool isPortOpen(int port) {
        // Create socket
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) return false;
        
        // Set socket to non-blocking mode for timeout
        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        
        // Setup address structure
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = inet_addr(target_ip.c_str());
        
        // Attempt connection
        int result = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
        
        if (result < 0 && errno == EINPROGRESS) {
            // Wait for connection with timeout
            fd_set fdset;
            FD_ZERO(&fdset);
            FD_SET(sock, &fdset);
            
            struct timeval timeout;
            timeout.tv_sec = TIMEOUT_SECONDS;
            timeout.tv_usec = 0;
            
            int select_result = select(sock + 1, NULL, &fdset, NULL, &timeout);
            
            if (select_result > 0) {
                int so_error;
                socklen_t len = sizeof(so_error);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
                if (so_error == 0) {
                    close(sock);
                    return true;
                }
            }
        }
        
        close(sock);
        return false;
    }
    
public:
    // Constructor
    PortScanner(string ip, int start, int end) {
        target_ip = ip;
        start_port = start;
        end_port = end;
    }
    
    // Scan ports
    void scan() {
        cout << "\n🔍 Scanning " << target_ip << " (ports " << start_port << "-" << end_port << ")" << endl;
        cout << "⏱️  Timeout: " << TIMEOUT_SECONDS << " second per port" << endl;
        cout << "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n" << endl;
        
        auto start_time = chrono::high_resolution_clock::now();
        int total_ports = end_port - start_port + 1;
        int scanned = 0;
        
        // Scan each port
        for (int port = start_port; port <= end_port; port++) {
            if (isPortOpen(port)) {
                open_ports.push_back(port);
                string service = getServiceName(port);
                cout << "✅ PORT " << port << " is OPEN";
                
                // Align output
                int padding = 20 - to_string(port).length();
                for (int i = 0; i < padding; i++) cout << " ";
                cout << " [" << service << "]" << endl;
            }
            
            scanned++;
            
            // Show progress every 100 ports
            if (scanned % 100 == 0) {
                int percent = (scanned * 100) / total_ports;
                cout << "📊 Progress: " << percent << "% (" << scanned << "/" << total_ports << ")" << endl;
            }
        }
        
        auto end_time = chrono::high_resolution_clock::now();
        auto duration = chrono::duration_cast<chrono::seconds>(end_time - start_time);
        
        // Print summary
        cout << "\n═══════════════════════════════════════════════════════════" << endl;
        cout << "📊 SCAN SUMMARY" << endl;
        cout << "═══════════════════════════════════════════════════════════" << endl;
        cout << "Target:     " << target_ip << endl;
        cout << "Ports:      " << total_ports << " scanned" << endl;
        cout << "Open ports: " << open_ports.size() << endl;
        cout << "Time:       " << duration.count() << " seconds" << endl;
        
        // List open ports
        cout << "\n📋 OPEN PORTS:" << endl;
        if (open_ports.empty()) {
            cout << "   No open ports found" << endl;
        } else {
            for (int port : open_ports) {
                string service = getServiceName(port);
                cout << "   • " << port << " - " << service << endl;
            }
        }
        
        // Security recommendations
        cout << "\n🔐 SECURITY RECOMMENDATIONS:" << endl;
        for (int port : open_ports) {
            if (port == 22) {
                cout << "   • SSH open - Use strong passwords or SSH keys" << endl;
            } else if (port == 80 || port == 443) {
                cout << "   • Web ports open - Keep web server updated" << endl;
            } else if (port == 3306 || port == 5432) {
                cout << "   • Database exposed - Restrict with firewall" << endl;
            }
        }
    }
};

// ============================================
// MAIN FUNCTION
// ============================================

int main(int argc, char* argv[]) {
    string target_ip;
    int start_port = 1;
    int end_port = 1024;
    
    // Print banner
    cout << "\n╔═══════════════════════════════════════════════════════════╗" << endl;
    cout << "║           🔍 C++ PORT SCANNER 🔍                          ║" << endl;
    cout << "║           Network Security & Discovery Tool               ║" << endl;
    cout << "╚═══════════════════════════════════════════════════════════╝" << endl;
    
    // Parse arguments
    if (argc < 2) {
        cout << "\n❌ Usage: ./port_scanner <IP_ADDRESS> [START_PORT] [END_PORT]" << endl;
        cout << "\n📝 Examples:" << endl;
        cout << "   ./port_scanner 127.0.0.1              # Scan localhost" << endl;
        cout << "   ./port_scanner 192.168.1.1 1 100      # Scan first 100 ports" << endl;
        cout << "   ./port_scanner google.com 80 443      # Scan web ports" << endl;
        cout << "\n⚠️  Only scan systems you own!" << endl;
        return 1;
    }
    
    target_ip = argv[1];
    
    if (argc >= 4) {
        start_port = atoi(argv[2]);
        end_port = atoi(argv[3]);
        
        if (start_port < 1 || start_port > MAX_PORTS || 
            end_port < 1 || end_port > MAX_PORTS) {
            cout << "❌ Invalid port range! Ports must be 1-65535" << endl;
            return 1;
        }
        if (start_port > end_port) {
            cout << "❌ Start port must be less than end port" << endl;
            return 1;
        }
    }
    
    // Confirm scan
    cout << "\n⚠️  Target: " << target_ip << endl;
    cout << "   Port range: " << start_port << "-" << end_port << endl;
    cout << "\n   Continue? (y/n): ";
    
    char confirm;
    cin >> confirm;
    
    if (confirm != 'y' && confirm != 'Y') {
        cout << "❌ Scan cancelled" << endl;
        return 0;
    }
    
    // Run scanner
    PortScanner scanner(target_ip, start_port, end_port);
    scanner.scan();
    
    return 0;
}
