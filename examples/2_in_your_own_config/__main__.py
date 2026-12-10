"""Call the main function, which shows the headers that the secure section of your own config gives.
To run this example: from the project root, call:
'poetry install' and then
'poetry run python ./examples/2_in_your_own_config -c ./examples/2_in_your_own_config/config.toml'
"""

import config  # pylint: disable=unused-import  # isort: skip

import sys

from main import main

sys.exit(main())
