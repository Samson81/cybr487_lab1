#! /usr/bin/env python
from unittest.mock import Mock, patch
import analyzer

#def test_analyze():
#	mock_args = Mock()
#	mock_args.ip = "190.160.1.1"
#	
#	with patch('builtins.print') as mock_print:
#		analyzer.analyze(mock_args)
#		mock_print.assert_called_once_with("Analyzing 190.160.1.1")

def test_print_usage():
	with patch('builtins.print') as mock_print:
		analyzer.print_usage()
		mock_print.assert_called_once_with("Usage: analyzer.py -i <target ip>")
		
