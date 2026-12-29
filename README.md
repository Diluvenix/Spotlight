# Spotlight

A modular, client-server platform for hosting and playing interactive GameShows over secure network connections.

The goal of this project is to provide an extensible platform for hosting various GameShow formats, particularly games inspired by formats featured on the [PietSmiet YouTube channel](https://www.youtube.com/@pietsmiet).

The project is primarily intended for private use and small groups rather than large-scale public hosting.

## Project Status

Spotlight Version 2 is currently in early development. The project is being rebuilt with a focus on modularity, extensibility, and a solid networking foundation.

### Development Roadmap

- [x] **Networking Library**
  - TCP communication and connection management
  - Packet framing and serialization
  - Secure communication using TLS
  - Packet handling and dispatching
- [ ] **Test Infrastructure**
  - Console-based TestClient
  - Minimal Server for protocol testing and simulated responses
  - Automated networking tests
- [ ] **Server Foundation**
  - Modular server architecture
  - Connection and player management
  - Task and lifecycle management
  - Administrative console
- [ ] **Client Foundation**
  - WPF client application
  - Connection and authentication interfaces
  - Lobby and player interfaces
- [ ] **Game Framework**
  - Extensible game architecture
  - Game and lobby lifecycle management
- [ ] **First Game Format**
  - Implement the format **"57"** ([YouTube video](https://www.youtube.com/watch?v=boFNtl8LjO8))

## Architecture

Spotlight is being developed as a modular system consisting of several independent components.

- **Networking Library**
  - Shared networking infrastructure for all applications
  - TCP-based communication
  - Packet framing and JSON serialization
  - TLS-based encryption and server authentication
- **Server**
  - .NET 10 Console Application
  - Cross-platform, without OS-specific server dependencies
  - Manages connections, authentication, players, lobbies, and game states
  - Provides an administrative console and extensible server infrastructure
- **Client**
  - .NET 10 WPF Application
  - Windows only
  - Provides the player and moderator interfaces
- **TestClient**
  - Lightweight console application
  - Used for testing connections, packet exchange, and protocol behavior
  - Supports predefined packet templates and automated reactions

## Security

Network communication is protected using TLS through .NET's `SslStream` implementation.

Servers use persistent certificates, with client-side certificate fingerprint verification to establish server identity without requiring publicly trusted certificates.

Application-level authentication and authorization are handled separately from transport security.

## Development Philosophy

This project is written and maintained by me.

**No AI-generated code is used in the project.** AI tools may only be used as a source of inspiration and as a helper on UI/UX design. All code is written by the author.

In particular, no code from AI responses is ever copied into the project. The intention is to keep the implementation understandable and fully under the author's control rather than relying on "vibe coding".

## Dependencies

### Serilog

The server uses [Serilog](https://serilog.net/) for structured logging.

Serilog is distributed under the **Apache License 2.0**.

## Font Acknowledgment

This project uses **Besley** — an open-source serif typeface designed by Owen Earl (Indestructible Type), inspired by the designs of Robert Besley.

Besley is distributed under the SIL Open Font License (OFL), which supports the free use and sharing of typefaces. This license can be found in the [Besley subdirectory](src/Spotlight.Client/Assets/Fonts/Besley/LICENSE.md).

For more information about the Besley font, please visit its [website](https://indestructibletype.com/Besley.html) and read the [README file](src/Spotlight.Client/Assets/Fonts/Besley/README.txt).

*I gratefully acknowledge and value the work of the designer and the open-source type community for making this font available.*

## Icon Acknowledgment

This project uses icons from **Feather Icons** — a collection of simple, beautiful, open-source icons.

Feather Icons are distributed under the MIT License, which permits free use, modification, and distribution.

For more information about Feather Icons, please visit [feathericons.com](https://feathericons.com/).

*I gratefully acknowledge the contributors and maintainers of Feather Icons for providing this clean and accessible icon set to the community.*

## License

The source code of **Spotlight** is licensed under the **MIT License**.

This license applies to the original code written for this project. Third-party software, libraries, fonts, and other assets included with or used by the project remain subject to their respective licenses.

The full MIT License is available in the [LICENSE file](LICENSE).

### Third-Party Licenses

The project uses third-party software and assets that are distributed under different licenses:

| Component     | License                   |
| ------------- | ------------------------- |
| Serilog       | Apache License 2.0        |

Their licenses and attribution information are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Third-party licenses are not replaced or superseded by the MIT License covering the original Spotlight source code.
