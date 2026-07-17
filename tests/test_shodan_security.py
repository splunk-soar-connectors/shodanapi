# File: test_shodan_security.py
# Copyright (c) Splunk Inc., 2023-2026

import json
import unittest
from pathlib import Path

from shodan_consts import SHODAN_ALLOWED_SEARCH_PARAMETERS, is_valid_search_parameter


REPO_ROOT = Path(__file__).resolve().parents[1]


class SearchParameterValidationTest(unittest.TestCase):
    def test_allows_only_documented_search_parameters(self):
        self.assertTrue(is_valid_search_parameter("facets"))
        self.assertTrue(is_valid_search_parameter("filters"))

    def test_rejects_path_traversal(self):
        self.assertFalse(is_valid_search_parameter("../../api-info"))
        self.assertFalse(is_valid_search_parameter("facets/../../account/profile"))

    def test_manifest_values_match_runtime_allowlist(self):
        manifest = json.loads((REPO_ROOT / "shodan.json").read_text())
        action = next(action for action in manifest["actions"] if action["identifier"] == "search_parameter")

        self.assertEqual(set(action["parameters"]["parameter_to_search"]["value_list"]), SHODAN_ALLOWED_SEARCH_PARAMETERS)


if __name__ == "__main__":
    unittest.main()
