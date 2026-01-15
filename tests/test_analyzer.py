#! /usr/bin/env python
import sys
import os
import unittest
import argparse
from unittest.mock import Mock, patch

#sdd parent directory to path so we can import analyzer
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from analyzer import analyze, main

@patch('analyzer.Scan')
@patch('analyzer.normalize_cidr')
@patch('analyzer.os.get_terminal_size')
def test_analyze_valid_ip(mock_term_size, mock_normalize, mock_scan_class):
    """Test analyze with valid IP address"""
    mock_term_size.return_value = Mock(columns=85)
    mock_normalize.return_value = '192.168.1.0/24'
    mock_scan_instance = Mock()
    mock_scan_instance.scan.return_value = ['192.168.1.1', '192.168.1.2']
    mock_scan_class.return_value = mock_scan_instance
    
    args = argparse.Namespace(ip='192.168.1.0/24', scan=None, timeout=None)
    
    analyze(args)
    
    mock_normalize.assert_called_once_with('192.168.1.0/24')
    mock_scan_instance.scan.assert_called_once()

@patch('analyzer.Scan')
@patch('analyzer.normalize_cidr')
@patch('analyzer.os.get_terminal_size')
def test_analyze_uses_defaults(mock_term_size, mock_normalize, mock_scan_class):
    """Test analyze uses default scan type and timeout"""
    mock_term_size.return_value = Mock(columns=85)
    mock_normalize.return_value = '192.168.1.0/24'
    mock_scan_instance = Mock()
    mock_scan_instance.scan.return_value = []
    mock_scan_class.return_value = mock_scan_instance
    
    args = argparse.Namespace(ip='192.168.1.0/24', scan=None, timeout=None)
    
    analyze(args)
    
    mock_scan_class.assert_called_once_with('192.168.1.0/24', timeout=2, scan_type='arp')

@patch('analyzer.analyze')
def test_main_with_ip_calls_analyze(mock_analyze):
    """Test main calls analyze when IP is provided"""
    args = argparse.Namespace(ip='192.168.1.0/24', scan=None, timeout=None)
    mock_parser = Mock()
    
    main(args, mock_parser)
    
    mock_analyze.assert_called_once_with(args)


@patch('analyzer.analyze')
def test_main_without_ip_does_not_call_analyze(mock_analyze):
    """Test main doesn't call analyze when IP is None"""
    args = argparse.Namespace(ip=None, scan=None, timeout=None)
    mock_parser = Mock()
    
    main(args, mock_parser)
    
    mock_analyze.assert_not_called()
