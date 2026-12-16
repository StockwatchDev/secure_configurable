"""Main function"""

from secure_configurable import secure_from_cli


def main() -> int:
    """Create the Secure object from the config file that is given with '-c', and show the headers that it sets."""
    secure = secure_from_cli()
    # in a web application, you would now give 'secure' to the middleware or the response hook of your framework
    for name, value in secure.headers.items():
        print(f"{name}: {value}")
    return 0


if __name__ == "__main__":
    main()
