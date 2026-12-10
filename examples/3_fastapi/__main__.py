"""Call the main function, which runs a FastAPI application that sets the configured security headers.
To run this example: from the project root, call:
'poetry install --with dev' (installs fastapi and uvicorn) and then
'poetry run python ./examples/3_fastapi -c ./examples/3_fastapi/config.toml'
and open http://127.0.0.1:8000, for example with 'curl -i http://127.0.0.1:8000'.
"""

import config  # pylint: disable=unused-import  # isort: skip

import sys

from main import main

sys.exit(main())
