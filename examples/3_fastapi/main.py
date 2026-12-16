"""Main function"""

import uvicorn
from config import ExampleConfig
from fastapi import FastAPI
from secure.middleware import SecureASGIMiddleware

app = FastAPI()
# The middleware sets the headers on every response, and replaces those that a route has set itself.
app.add_middleware(SecureASGIMiddleware, secure=ExampleConfig.get().secure_config.as_secure())


@app.get("/")
async def root() -> dict[str, str]:
    """A route; look at the headers of its response."""
    return {"message": "Hello, world!"}


def main() -> int:
    """Run the application."""
    uvicorn.run(app, host="127.0.0.1", port=8000)
    return 0


if __name__ == "__main__":
    main()
