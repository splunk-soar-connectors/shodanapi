# This source file is shodan_consts.py.
#
# Copyright (c) 2023-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

SHODAN_BASE_URL = "https://api.shodan.io"
SHODAN_API_KEY = "api_key"  # pragma: allowlist secret
SHODAN_DEFAULT_TIMEOUT = "30"
SHODAN_ALLOWED_SEARCH_PARAMETERS = frozenset({"facets", "filters"})


def is_valid_search_parameter(value):
    """Return whether a search-parameter value maps to an allowed endpoint."""
    return value in SHODAN_ALLOWED_SEARCH_PARAMETERS


def should_verify_server_cert(config):
    """Default TLS server certificate verification to enabled."""
    return config.get("verify_server_cert", True)


def format_connection_error(error):
    """Describe a transport failure without rendering its potentially secret URL."""
    return f"Error Connecting to server. Details: {type(error).__name__}"
