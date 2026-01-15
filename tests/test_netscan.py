#! /usr/bin/env python
import sys
import os
import unittest
import argparse
from unittest.mock import Mock, patch

#sdd parent directory to path so we can import analyzer
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from analyzer import main
from netscan import scan_network

@patch('netscan.Scan')
@patch('netscan.normalize_cidr')
@patch('netscan.os.get_terminal_size')
def test_scan_network_valid_ip(mock_term_size, mock_normalize, mock_scan_class):
    """Test scan_network with valid IP address"""
    mock_term_size.return_value = Mock(columns=85)
    mock_normalize.return_value = '192.168.1.0/24'
    mock_scan_instance = Mock()
    mock_scan_instance.scan.return_value = ['192.168.1.1', '192.168.1.2']
    mock_scan_class.return_value = mock_scan_instance
    
    args = argparse.Namespace(ip='192.168.1.0/24', selfscan=False, protocol=None, timeout=None)
    
    scan_network(args)
    
    mock_normalize.assert_called_once_with('192.168.1.0/24')
    mock_scan_instance.scan.assert_called_once()

@patch('netscan.Scan')
@patch('netscan.normalize_cidr')
@patch('netscan.os.get_terminal_size')
def test_scan_network_uses_defaults(mock_term_size, mock_normalize, mock_scan_class):
    """Test scan_network uses default scan type and timeout"""
    mock_term_size.return_value = Mock(columns=85)
    mock_normalize.return_value = '192.168.1.0/24'
    mock_scan_instance = Mock()
    mock_scan_instance.scan.return_value = []
    mock_scan_class.return_value = mock_scan_instance
    
    args = argparse.Namespace(ip='192.168.1.0/24', selfscan=False, protocol=None, timeout=None)
    
    scan_network(args)
    
    mock_scan_class.assert_called_once_with('192.168.1.0/24', timeout=2, scan_type='arp')

@patch('analyzer.scan_network')
def test_main_with_ip_calls_scan_network(mock_scan_network):
    """Test main calls scan_network when IP is provided"""
    args = argparse.Namespace(ip='192.168.1.0/24', selfscan=False, protocol=None, timeout=None)
    mock_parser = Mock()
    
    main(args, mock_parser)
    
    mock_scan_network.assert_called_once_with(args)


@patch('analyzer.scan_network')
def test_main_without_ip_does_not_call_scan_network(mock_scan_network):
    """Test main doesn't call scan_network when IP is None"""
    args = argparse.Namespace(ip=None, selfscan=False, protocol=None, timeout=None)
    mock_parser = Mock()
    
    main(args, mock_parser)
    
    mock_scan_network.assert_not_called()
