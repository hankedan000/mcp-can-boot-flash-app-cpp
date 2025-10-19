# MCP-CAN-Boot Flash-App

![MCP-CAN-Boot logo](https://raw.githubusercontent.com/crycode-de/mcp-can-boot/main/doc/mcp-can-boot-256.png)

A C++ port of [the original](https://github.com/crycode-de/mcp-can-boot-flash-app) node-based flash application by [crycode-de](https://github.com/crycode-de). A flash application for **[MCP-CAN-Boot](https://github.com/crycode-de/mcp-can-boot)**, a CAN bus bootloader for **AVR microcontrollers** attached to an **MCP2515** CAN controller.

## The bootloader

More information about the bootloader are available in the official repository: [https://github.com/crycode-de/mcp-can-boot](https://github.com/crycode-de/mcp-can-boot)

## Requirements

* CMake version 3.5 or higher
* SocketCAN (install on debian linux with `sudo apt-get install can-utils`)
* The system where the flash-app is run needs a CAN interface to which the target MCU is connected.

  This may be a Raspberry Pi with an attached MCP2515 CAN controller, for example.

## Usage

```sh
cd mcp-can-boot-flash-app-cpp
cmake -S . -B build         # configure the project
cmake --build build/        # build the project

# Run the app locally
./build/src/flash-app [...]

# Or install it globally if you need it more often (recommended):
sudo cmake --install build/ # install project to system
flash-app [...]
```

## Flash-App parameters

```plain
  -f, --file <file>     Hex file to flash (or '-' for stdin/stdout)
  -i, --iface <iface>   CAN interface (default: can0)
  -p, --partno <partno> AVR device part number (e.g., m1284p)
  -m, --mcuid <id>      MCU bootloader ID (hex or decimal)
  -e                    Erase flash before flashing
  -V                    Do not verify after flashing
  -r <maxaddr>          Read flash up to max address and save to file
  -F                    Force flashing even on version mismatch
  --reset <id#data>     Send CAN reset message at startup
  --can-id-mcu <id>     CAN-ID from MCU to remote (default: 0x1FFFFF01)
  --can-id-remote <id>  CAN-ID from remote to MCU (default: 0x1FFFFF02)
  --sff                 Use Standard Frame Format (SFF)
  --ping <ms>           Send ping interval in ms (default 75)
  -v, --verbose         Enable verbose logging
  -h, --help            Show this help menu
```

Examples:

```sh
flash-app -f firmware.hex -p m1284p -m 0x0042
flash-app -f firmware.hex -p m1284p -m 0x0042 --reset 020040FF#4201FA
flash-app -f firmware.hex -p m1284p -m 0x0042 --reset 020040FF#4201FA --ping 75
flash-app -r -f - -p m328p -m 0x0042
```

## License

**CC BY-NC-SA 4.0**

[Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-nc-sa/4.0/)