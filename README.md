🔐 Abobi StegoLab

Open Steganography & Encryption Laboratory

Abobi StegoLab is an educational cybersecurity project focused on encrypting confidential messages and concealing them inside digital media.

The project aims to make steganography more accessible through an open, documented format that allows independently developed tools to work with compatible hidden-message data.

«Project status: Under development. The current implementation focuses on PNG image steganography. Features and interoperability claims are subject to testing.»

🎯 Project Vision

Our goal is to develop a multi-format steganography platform with an open interoperability standard.

We want developers to be able to build independent applications that can embed and extract compatible hidden messages without depending on the Abobi StegoLab website.

🛠️ Technologies

The project is built around technologies including:

- HTML5
- CSS3
- JavaScript
- Python
- Web Crypto API
- PNG Least Significant Bit (LSB) steganography

Cryptographic components and algorithms documented in the implementation will be listed here as they are verified.

✨ Current Project Scope

The project is being developed around these capabilities:

- Password-protected message encryption
- Concealing messages inside PNG images
- Extracting hidden messages
- A browser-based interface
- A Python-based extraction utility
- An open binary format specification

Note: These capabilities are under development and must be tested for correctness and compatibility before being considered production-ready.

📁 Project Structure

Abobi-StegoLab/
│
├── README.md
│
├── web/
│   ├── index.html
│   ├── style.css
│   └── app.js
│
├── tools/
│   ├── stegolab.py
│   └── requirements.txt
│
├── docs/
│   └── FORMAT.md
│
└── LICENSE

🚀 Getting Started

1. Clone the repository

git clone https://github.com/adegboroenoch004-cmyk/Abobi-StegoLab..git

2. Enter the project directory

cd Abobi-StegoLab

3. Install Python dependencies

python -m pip install -r tools/requirements.txt

4. Run the web application locally

cd web
python -m http.server 8000

Open the following address in your browser:

http://localhost:8000

The Web Crypto API requires a secure context, such as localhost or HTTPS.

5. Python extraction utility

The Python utility is located in:

tools/stegolab.py

Its extraction command and usage instructions will be documented here once verified against the actual implementation.

🔄 Interoperability

Abobi StegoLab aims to support independent implementations through a documented format called:

ASIF — Abobi StegoLab Interoperability Format

The format specification is located at:

docs/FORMAT.md

The long-term goal is to allow other developers to create compatible embedding and extraction tools.

Cross-tool compatibility must be tested before interoperability is considered established.

🖼️ Supported Media Formats

Format| Status
PNG| Current development focus
BMP| Planned
WAV| Planned
JPEG| Requires a different embedding approach

JPEG uses lossy compression, which can destroy information stored using ordinary LSB techniques. It therefore requires a different steganographic approach.

🔐 Security Notice

Abobi StegoLab is intended for educational purposes, authorized cybersecurity research, and legitimate privacy applications.

Important considerations:

- Steganography does not guarantee that hidden information is undetectable.
- Encryption does not eliminate the possibility of data loss or exposure.
- Keep passwords secure.
- Do not use this project to conceal unlawful activities or compromise systems.
- This project has not undergone an independent security audit.

Do not use the project to protect highly sensitive information until its implementation has been properly reviewed and tested.

🤝 Contributions

Contributions, suggestions, testing, and improvements are welcome.

Developers interested in steganography, cryptography, Python, JavaScript, and cybersecurity are encouraged to explore the project.

👨‍💻 Developer

Abobi

Cybersecurity Student | Technology Enthusiast

GitHub: https://github.com/adegboroenoch004-cmyk

📜 License

This project is intended to use the MIT License.

See the "LICENSE" file for the applicable terms.
