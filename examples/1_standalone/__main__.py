"""Call the main function, which shows the headers that a config file gives.
To run this example: from the project root, call:
'poetry install' and then
'poetry run python ./examples/1_standalone -c ./examples/1_standalone/config.toml'
"""

import sys

from main import main

sys.exit(main())
