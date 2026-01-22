#! /usr/bin/env python
import sys
import os
import unittest
import argparse

from unittest.mock import Mock, patch, call

#sdd parent directory to path so we can import analyzer
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import analyzer

@patch('analyzer.scan_network')
@patch('analyzer.netscan_report')
def test_main_with_ip_scans_network(mock_report, mock_scan):
    """Test main calls scan_network and netscan_report when IP is provided"""
    mock_scan.return_value = ['192.168.1.1', '192.168.1.2']
    args = argparse.Namespace(
        ip='192.168.1.0/24', 
        protocol='arp', 
        selfscan=False, 
        timeout=2, 
        traceroute=None
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_scan.assert_called_once_with(args)
    mock_report.assert_called_once_with(
        ['192.168.1.1', '192.168.1.2'], 
        'arp', 
        None, 
        2
    )

@patch('analyzer.scan_self')
@patch('analyzer.selfscan_report')
def test_main_with_selfscan(mock_report, mock_scan):
    """Test main calls scan_self and selfscan_report when selfscan flag is set"""
    mock_results = {'interface': 'eth0', 'ip': '192.168.1.100'}
    mock_scan.return_value = mock_results
    args = argparse.Namespace(
        ip=None, 
        protocol=None, 
        selfscan=True, 
        timeout=None, 
        traceroute=None
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_scan.assert_called_once()
    mock_report.assert_called_once_with(mock_results)

@patch('analyzer.scan_network')
@patch('analyzer.netscan_report')
def test_main_with_traceroute_icmp(mock_report, mock_scan):
    """Test main passes traceroute parameter correctly"""
    mock_scan.return_value = ['10.0.0.1']
    args = argparse.Namespace(
        ip='10.0.0.0/24', 
        protocol='tcp', 
        selfscan=False, 
        timeout=5, 
        traceroute='icmp'
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_report.assert_called_once_with(['10.0.0.1'], 'tcp', 'icmp', 5)

@patch('analyzer.scan_network')
@patch('analyzer.netscan_report')
def test_main_with_traceroute_tcp(mock_report, mock_scan):
    """Test main handles TCP traceroute option"""
    mock_scan.return_value = ['172.16.0.1']
    args = argparse.Namespace(
        ip='172.16.0.0/16', 
        protocol='arp', 
        selfscan=False, 
        timeout=3, 
        traceroute='tcp'
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_report.assert_called_once_with(['172.16.0.1'], 'arp', 'tcp', 3)

@patch('analyzer.scan_network')
@patch('analyzer.scan_self')
@patch('analyzer.netscan_report')
@patch('analyzer.selfscan_report')
def test_main_with_both_ip_and_selfscan(mock_self_report, 
                                        mock_net_report, mock_self_scan, 
                                        mock_net_scan):
    """Test main handles both IP scan and selfscan together"""
    mock_net_scan.return_value = ['192.168.1.1']
    mock_self_scan.return_value = {'interface': 'wlan0'}
    args = argparse.Namespace(
        ip='192.168.1.0/24', 
        protocol='arp', 
        selfscan=True, 
        timeout=2, 
        traceroute=None
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    # Both scans should be called
    mock_net_scan.assert_called_once_with(args)
    mock_self_scan.assert_called_once()
    # Both reports should be generated
    mock_net_report.assert_called_once()
    mock_self_report.assert_called_once()

def test_main_no_args_prints_help():
    """Test main prints help when no arguments provided"""
    args = argparse.Namespace(
        ip=None, 
        protocol=None, 
        selfscan=False, 
        timeout=None, 
        traceroute=None
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_parser.print_help.assert_called_once()

@patch('analyzer.scan_network')
@patch('analyzer.netscan_report')
def test_main_with_default_protocol(mock_report, mock_scan):
    """Test main handles None protocol (should use default)"""
    mock_scan.return_value = ['192.168.1.1']
    args = argparse.Namespace(
        ip='192.168.1.1', 
        protocol=None, 
        selfscan=False, 
        timeout=None, 
        traceroute=None
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_scan.assert_called_once_with(args)
    mock_report.assert_called_once_with(['192.168.1.1'], None, None, None)

@patch('analyzer.scan_network')
@patch('analyzer.netscan_report')
def test_main_empty_scan_results(mock_report, mock_scan):
    """Test main handles empty scan results"""
    mock_scan.return_value = []
    args = argparse.Namespace(
        ip='192.168.1.0/24', 
        protocol='arp', 
        selfscan=False, 
        timeout=2, 
        traceroute=None
    )
    mock_parser = Mock()
    
    analyzer.main(args, mock_parser)
    
    mock_scan.assert_called_once_with(args)
    mock_report.assert_called_once_with([], 'arp', None, 2)
