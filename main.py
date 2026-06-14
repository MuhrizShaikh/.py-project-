"""
main.py

This is the main driver script for the Three-Layer Secure Cipher System.
It implements:
1. A CLI menu interface.
2. An embedded HTTP server (GUI host) that runs locally on port 3000.
3. API endpoints for key generation, encryption, and decryption.
4. Automatic opening of the Web GUI in the user's default browser.
"""

import json
import time
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from ciphers import PlayfairCipher, HillCipher
from rsa_utils import RSA

# Global variables to store session states
global_rsa = RSA(key_size_min=100, key_size_max=300)
last_encrypted_data = {}

# HTML, CSS, and JS Content for the Web GUI
HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Three-Layer Cryptographic System</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-gradient: #ffffff;
            --card-bg: #ffffff;
            --card-border: #000000;
            --primary: #000000;
            --primary-hover: #333333;
            --accent: #000000;
            --accent-hover: #333333;
            --text-main: #000000;
            --text-muted: #666666;
            --success: #000000;
            --danger: #000000;
            --bg-input: #ffffff;
            --glow-color: rgba(0, 0, 0, 0.05);
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: 'Inter', sans-serif;
            transition: all 0.2s ease;
        }

        body {
            background: var(--bg-gradient);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 2rem 1rem;
        }

        header {
            text-align: center;
            margin-bottom: 2.5rem;
            max-width: 800px;
        }

        h1 {
            font-size: 2.2rem;
            font-weight: 700;
            color: #000000;
            margin-bottom: 0.5rem;
        }

        .subtitle {
            color: var(--text-muted);
            font-size: 1rem;
            font-weight: 400;
        }

        .container {
            max-width: 1200px;
            width: 100%;
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 2rem;
        }

        @media (max-width: 900px) {
            .container {
                grid-template-columns: 1fr;
            }
        }

        .card {
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 8px;
            padding: 2rem;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.05);
        }

        .card-title {
            font-size: 1.25rem;
            font-weight: 700;
            margin-bottom: 1.5rem;
            color: var(--text-main);
            border-left: 4px solid var(--primary);
            padding-left: 0.75rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .form-group {
            margin-bottom: 1.25rem;
        }

        label {
            display: block;
            font-size: 0.875rem;
            font-weight: 600;
            color: var(--text-muted);
            margin-bottom: 0.5rem;
        }

        input[type="text"], textarea {
            width: 100%;
            background: var(--bg-input);
            border: 1px solid var(--card-border);
            border-radius: 4px;
            padding: 0.75rem 1rem;
            color: var(--text-main);
            font-size: 0.95rem;
            outline: none;
        }

        input[type="text"]:focus, textarea:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px var(--glow-color);
        }

        .matrix-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 0.5rem;
            max-width: 180px;
        }

        .matrix-input {
            text-align: center;
            font-weight: 600;
            font-size: 1.1rem;
            padding: 0.5rem !important;
            border: 1px solid var(--card-border) !important;
        }

        .btn {
            display: inline-block;
            background: var(--primary);
            color: white;
            border: 1px solid var(--primary);
            padding: 0.75rem 1.5rem;
            border-radius: 4px;
            font-weight: 600;
            cursor: pointer;
            text-align: center;
            width: 100%;
            font-size: 1rem;
            margin-top: 1rem;
        }

        .btn:hover {
            background: var(--primary-hover);
            border-color: var(--primary-hover);
        }

        .btn:active {
            transform: translateY(1px);
        }

        .btn:disabled {
            background: #cccccc;
            border-color: #cccccc;
            cursor: not-allowed;
            color: #666666;
        }

        .btn-secondary {
            background: transparent;
            border: 1px solid var(--primary);
            color: var(--primary);
        }

        .btn-secondary:hover {
            background: rgba(0, 0, 0, 0.05);
        }

        .result-box {
            background: var(--bg-input);
            border: 1px dashed var(--card-border);
            border-radius: 4px;
            padding: 1rem;
            font-family: monospace;
            font-size: 0.95rem;
            color: var(--text-main);
            word-break: break-all;
            min-height: 48px;
            display: flex;
            align-items: center;
        }

        .timing-container {
            margin-top: 1.5rem;
        }

        .timing-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 0.5rem;
            font-size: 0.9rem;
        }

        .timing-bar-bg {
            background: #ffffff;
            height: 8px;
            border-radius: 4px;
            width: 100%;
            margin-top: 0.25rem;
            overflow: hidden;
            border: 1px solid var(--card-border);
        }

        .timing-bar-fill {
            background: var(--primary);
            height: 100%;
            width: 0%;
            border-radius: 4px;
        }

        .badge {
            background: #ffffff;
            border: 1px solid #000000;
            color: var(--primary);
            font-size: 0.75rem;
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-weight: 600;
        }

        .error-message {
            color: #000000;
            background: #ffffff;
            border: 1px solid #000000;
            padding: 0.5rem;
            font-size: 0.85rem;
            margin-top: 0.5rem;
            display: none;
        }

        /* Matrix Visualizer */
        .playfair-grid {
            display: grid;
            grid-template-columns: repeat(5, 1fr);
            gap: 4px;
            max-width: 200px;
            margin: 1rem auto;
        }

        .playfair-cell {
            background: var(--bg-input);
            border: 1px solid var(--card-border);
            border-radius: 4px;
            display: flex;
            align-items: center;
            justify-content: center;
            aspect-ratio: 1;
            font-weight: 700;
            font-size: 1rem;
            color: var(--text-main);
        }

        .footer {
            margin-top: 3rem;
            color: var(--text-muted);
            font-size: 0.85rem;
            text-align: center;
        }
    </style>
</head>
<body>

    <header>
        <h1>Three-Layer Secure Cipher System</h1>
        <p class="subtitle">Instructor Cryptography Dashboard (Playfair + Hill + RSA Key Exchange)</p>
    </header>

    <div class="container">
        <!-- Input Configuration Card -->
        <div class="card">
            <div class="card-title">
                Encryption Input
                <span class="badge">Layer 1 & 2 Config</span>
            </div>
            
            <div class="form-group">
                <label for="plaintext">Plaintext Message</label>
                <textarea id="plaintext" rows="3" placeholder="Enter plaintext message (e.g. HELLO WORLD)">HELLO WORLD</textarea>
            </div>

            <div class="form-group">
                <label for="playfair_key">Playfair Keyword (Substitution Key)</label>
                <input type="text" id="playfair_key" value="SECURITY" placeholder="E.g. SECURITY">
            </div>

            <div class="form-group">
                <label>Hill Matrix Key (2x2 Diffusion Matrix)</label>
                <div class="matrix-grid">
                    <input type="number" id="h00" class="matrix-input" value="3" min="0" max="25">
                    <input type="number" id="h01" class="matrix-input" value="3" min="0" max="25">
                    <input type="number" id="h10" class="matrix-input" value="2" min="0" max="25">
                    <input type="number" id="h11" class="matrix-input" value="5" min="0" max="25">
                </div>
                <div id="matrix-error" class="error-message"></div>
            </div>

            <button class="btn" id="encrypt-btn">Encrypt & Generate RSA Keys</button>

            <!-- Playfair Matrix Visualization -->
            <div style="margin-top: 2rem; border-top: 1px solid var(--card-border); padding-top: 1.5rem;">
                <label style="text-align: center;">Generated 5x5 Playfair Key Matrix</label>
                <div class="playfair-grid" id="playfair-matrix-view">
                    <!-- Dynamic Grid -->
                    <div class="playfair-cell">S</div><div class="playfair-cell">E</div><div class="playfair-cell">C</div><div class="playfair-cell">U</div><div class="playfair-cell">R</div>
                    <div class="playfair-cell">I</div><div class="playfair-cell">T</div><div class="playfair-cell">Y</div><div class="playfair-cell">A</div><div class="playfair-cell">B</div>
                    <div class="playfair-cell">D</div><div class="playfair-cell">F</div><div class="playfair-cell">G</div><div class="playfair-cell">H</div><div class="playfair-cell">K</div>
                    <div class="playfair-cell">L</div><div class="playfair-cell">M</div><div class="playfair-cell">N</div><div class="playfair-cell">O</div><div class="playfair-cell">P</div>
                    <div class="playfair-cell">Q</div><div class="playfair-cell">V</div><div class="playfair-cell">W</div><div class="playfair-cell">X</div><div class="playfair-cell">Z</div>
                </div>
            </div>
        </div>

        <!-- Output and Metrics Card -->
        <div class="card">
            <div class="card-title">
                Cryptographic Trace & Decryption
                <span class="badge" id="rsa-badge">RSA Active</span>
            </div>

            <div class="form-group">
                <label>Playfair Ciphertext (Layer 1 Output)</label>
                <div class="result-box" id="pf-ciphertext">-</div>
            </div>

            <div class="form-group">
                <label>Final Ciphertext (Layer 2 Hill Output)</label>
                <div class="result-box" id="hill-ciphertext" style="font-weight: 700;">-</div>
            </div>

            <div class="form-group">
                <label>RSA Encrypted Playfair Key (Layer 3 String)</label>
                <div class="result-box" id="rsa-pf-key" style="font-size: 0.8rem; height: auto;">-</div>
            </div>

            <div class="form-group">
                <label>RSA Encrypted Hill Matrix (Layer 3 Matrix)</label>
                <div class="result-box" id="rsa-hill-key" style="font-size: 0.8rem; height: auto;">-</div>
            </div>

            <button class="btn btn-secondary" id="decrypt-btn" disabled>Decrypt Stored Ciphertext</button>

            <div class="form-group" style="margin-top: 1.5rem;">
                <label>Recovered Plaintext (Decryption Output)</label>
                <div class="result-box" id="recovered-plaintext" style="font-weight: 700;">-</div>
            </div>

            <!-- Performance Metrics -->
            <div class="timing-container" style="border-top: 1px solid var(--card-border); padding-top: 1.5rem;">
                <h4 style="font-size: 0.95rem; margin-bottom: 1rem; color: var(--text-muted);">Performance Analytics</h4>
                
                <div class="timing-row">
                    <span>Playfair Encryption Time</span>
                    <span id="t-pf" style="font-weight: 600;">0.00 ms</span>
                </div>
                <div class="timing-bar-bg"><div class="timing-bar-fill" id="b-pf"></div></div>

                <div class="timing-row" style="margin-top: 0.75rem;">
                    <span>Hill Encryption Time</span>
                    <span id="t-hill" style="font-weight: 600;">0.00 ms</span>
                </div>
                <div class="timing-bar-bg"><div class="timing-bar-fill" id="b-hill"></div></div>

                <div class="timing-row" style="margin-top: 0.75rem;">
                    <span>RSA Key Encryption Time</span>
                    <span id="t-rsa" style="font-weight: 600;">0.00 ms</span>
                </div>
                <div class="timing-bar-bg"><div class="timing-bar-fill" id="b-rsa"></div></div>

                <div class="timing-row" style="margin-top: 1rem; font-size: 1rem; border-top: 1px dashed var(--card-border); padding-top: 0.5rem;">
                    <span style="font-weight: 600;">Total Enc / Dec Time</span>
                    <span id="t-total" style="font-weight: 700;">0.00 ms / 0.00 ms</span>
                </div>
            </div>
        </div>
    </div>

    <div class="footer">
        Three-Layer Cryptographic System (Playfair, Hill, and RSA). Created with Python Standard Libraries.
    </div>

    <script>
        let latestEncryptPayload = null;

        // Encrypt action
        document.getElementById('encrypt-btn').addEventListener('click', async () => {
            const plaintext = document.getElementById('plaintext').value;
            const playfair_key = document.getElementById('playfair_key').value;
            const h00 = parseInt(document.getElementById('h00').value);
            const h01 = parseInt(document.getElementById('h01').value);
            const h10 = parseInt(document.getElementById('h10').value);
            const h11 = parseInt(document.getElementById('h11').value);

            // Basic validation
            if (!plaintext.trim()) {
                alert("Please enter some plaintext.");
                return;
            }
            if (!playfair_key.trim()) {
                alert("Please enter a Playfair keyword.");
                return;
            }

            const matrix = [[h00, h01], [h10, h11]];
            const matrixErr = document.getElementById('matrix-error');
            matrixErr.style.display = 'none';

            try {
                const response = await fetch('/api/encrypt', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        plaintext: plaintext,
                        playfair_key: playfair_key,
                        hill_matrix: matrix
                    })
                });
                
                const data = await response.json();
                if (data.error) {
                    matrixErr.innerText = data.error;
                    matrixErr.style.display = 'block';
                    return;
                }

                // Show values
                document.getElementById('pf-ciphertext').innerText = data.playfair_ciphertext;
                document.getElementById('hill-ciphertext').innerText = data.final_ciphertext;
                document.getElementById('rsa-pf-key').innerText = JSON.stringify(data.rsa_encrypted_playfair_key);
                document.getElementById('rsa-hill-key').innerText = JSON.stringify(data.rsa_encrypted_hill_key);
                
                // Show timing
                document.getElementById('t-pf').innerText = `${data.timings.playfair_enc.toFixed(2)} ms`;
                document.getElementById('t-hill').innerText = `${data.timings.hill_enc.toFixed(2)} ms`;
                document.getElementById('t-rsa').innerText = `${data.timings.rsa_enc.toFixed(2)} ms`;
                document.getElementById('t-total').innerText = `${data.timings.total_enc.toFixed(2)} ms / 0.00 ms`;

                // Set widths
                const maxVal = Math.max(data.timings.playfair_enc, data.timings.hill_enc, data.timings.rsa_enc, 0.001);
                document.getElementById('b-pf').style.width = `${(data.timings.playfair_enc / maxVal) * 100}%`;
                document.getElementById('b-hill').style.width = `${(data.timings.hill_enc / maxVal) * 100}%`;
                document.getElementById('b-rsa').style.width = `${(data.timings.rsa_enc / maxVal) * 100}%`;

                // Enable decryption
                document.getElementById('decrypt-btn').disabled = false;
                document.getElementById('recovered-plaintext').innerText = "-";

                // Generate playfair visual matrix
                renderPlayfairMatrix(data.playfair_matrix);

                // Save payload for decryption
                latestEncryptPayload = {
                    ciphertext: data.final_ciphertext,
                    encrypted_playfair_key: data.rsa_encrypted_playfair_key,
                    encrypted_hill_key: data.rsa_encrypted_hill_key
                };
            } catch (err) {
                console.error("Encrypt error:", err);
            }
        });

        // Decrypt action
        document.getElementById('decrypt-btn').addEventListener('click', async () => {
            if (!latestEncryptPayload) return;

            try {
                const response = await fetch('/api/decrypt', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(latestEncryptPayload)
                });
                
                const data = await response.json();
                if (data.error) {
                    alert("Decryption Error: " + data.error);
                    return;
                }

                document.getElementById('recovered-plaintext').innerText = data.recovered_plaintext;
                
                // Update total timing
                const totalEncStr = document.getElementById('t-total').innerText.split('/')[0].trim();
                document.getElementById('t-total').innerText = `${totalEncStr} / ${data.timings.total_dec.toFixed(2)} ms`;
            } catch (err) {
                console.error("Decrypt error:", err);
            }
        });

        function renderPlayfairMatrix(matrix) {
            const container = document.getElementById('playfair-matrix-view');
            container.innerHTML = "";
            for (let r = 0; r < 5; r++) {
                for (let c = 0; c < 5; c++) {
                    const cell = document.createElement('div');
                    cell.className = 'playfair-cell';
                    cell.innerText = matrix[r][c];
                    container.appendChild(cell);
                }
            }
        }
    </script>
</body>
</html>
"""


class CryptographyAPIHandler(BaseHTTPRequestHandler):
    """Custom request handler for local web GUI and REST API endpoints."""

    def log_message(self, format, *args):
        # Suppress normal HTTP logging to keep console clean for the CLI menu
        pass

    def _set_headers(self, content_type="application/json"):
        self.send_response(200)
        self.send_header("Content-type", content_type)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_OPTIONS(self):
        self._set_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_CONTENT.encode("utf-8"))
        else:
            self.send_error(404, "Not Found")

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length)

        try:
            payload = json.loads(post_data.decode("utf-8"))
        except Exception:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Malformed JSON payload"}).encode("utf-8"))
            return

        if self.path == "/api/encrypt":
            self._set_headers()
            try:
                plaintext = payload.get("plaintext", "")
                playfair_key = payload.get("playfair_key", "SECURITY")
                hill_matrix = payload.get("hill_matrix", [[3, 3], [2, 5]])

                # Timing: Playfair Encryption
                t0 = time.perf_counter()
                playfair = PlayfairCipher(playfair_key)
                pf_ct = playfair.encrypt(plaintext)
                t_pf = (time.perf_counter() - t0) * 1000

                # Timing: Hill Encryption
                t0 = time.perf_counter()
                hill = HillCipher(hill_matrix)
                hill_ct = hill.encrypt(pf_ct)
                t_hill = (time.perf_counter() - t0) * 1000

                # Timing: RSA Key Encryption
                t0 = time.perf_counter()
                rsa_pf_key = global_rsa.encrypt_string(playfair_key)
                rsa_hill_key = global_rsa.encrypt_matrix(hill_matrix)
                t_rsa = (time.perf_counter() - t0) * 1000

                total_enc = t_pf + t_hill + t_rsa

                # Store globally for the CLI/Decryption workflow if needed
                global last_encrypted_data
                last_encrypted_data = {
                    "final_ciphertext": hill_ct,
                    "rsa_encrypted_playfair_key": rsa_pf_key,
                    "rsa_encrypted_hill_key": rsa_hill_key,
                    "playfair_key": playfair_key,
                    "hill_matrix": hill_matrix,
                }

                response = {
                    "playfair_ciphertext": pf_ct,
                    "final_ciphertext": hill_ct,
                    "rsa_encrypted_playfair_key": rsa_pf_key,
                    "rsa_encrypted_hill_key": rsa_hill_key,
                    "playfair_matrix": playfair.matrix,
                    "timings": {
                        "playfair_enc": t_pf,
                        "hill_enc": t_hill,
                        "rsa_enc": t_rsa,
                        "total_enc": total_enc,
                    },
                }
                self.wfile.write(json.dumps(response).encode("utf-8"))

            except Exception as e:
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))

        elif self.path == "/api/decrypt":
            self._set_headers()
            try:
                hill_ct = payload.get("ciphertext", "")
                enc_pf_key = payload.get("encrypted_playfair_key", [])
                enc_hill_key = payload.get("encrypted_hill_key", [])

                if not hill_ct or not enc_pf_key or not enc_hill_key:
                    raise ValueError("Missing required ciphertext or encrypted keys for decryption.")

                t0 = time.perf_counter()
                # 1. RSA Decrypt keys
                decrypted_pf_key = global_rsa.decrypt_string(enc_pf_key)
                decrypted_hill_matrix = global_rsa.decrypt_matrix(enc_hill_key)

                # 2. Hill Decrypt
                hill = HillCipher(decrypted_hill_matrix)
                hill_pt = hill.decrypt(hill_ct)

                # 3. Playfair Decrypt
                playfair = PlayfairCipher(decrypted_pf_key)
                recovered_pt = playfair.decrypt(hill_pt)
                
                t_total_dec = (time.perf_counter() - t0) * 1000

                response = {
                    "recovered_plaintext": recovered_pt,
                    "timings": {
                        "total_dec": t_total_dec
                    }
                }
                self.wfile.write(json.dumps(response).encode("utf-8"))

            except Exception as e:
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
        else:
            self.send_error(404, "Not Found")


def run_http_server(port=8080):
    """Runs the web server to host the Web GUI."""
    server_address = ("", port)
    httpd = HTTPServer(server_address, CryptographyAPIHandler)
    
    # Launch browser automatically
    try:
        webbrowser.open(f"http://localhost:{port}/")
    except Exception:
        pass
        
    httpd.serve_forever()


def main():
    server_port = 8080
    print(f"[System] Starting Three-Layer Cryptographic Web GUI at http://localhost:{server_port}/")
    try:
        run_http_server(server_port)
    except KeyboardInterrupt:
        print("\nWeb server stopped. Exiting.")


if __name__ == "__main__":
    main()
