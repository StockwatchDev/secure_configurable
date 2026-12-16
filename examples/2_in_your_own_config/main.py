"""Main function"""

from config import ExampleConfig


def main() -> int:
    """Show the headers that the secure section of the config sets."""
    secure = ExampleConfig.get().secure_config.as_secure()
    print(f"Headers for {ExampleConfig.get().my_app.name}:")
    for name, value in secure.headers.items():
        print(f"{name}: {value}")
    return 0


if __name__ == "__main__":
    main()
