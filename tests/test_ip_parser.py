import unittest
import sys
import os

#sdd parent directory to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from parsing.ip_parser import normalize_cidr

def test_full_ip_address():
    """Test with a complete IP address (4 octets)"""
    result = normalize_cidr('192.168.1.1')
    assert result == '192.168.1.1/32'


def test_cidr_notation_input():
    """Test with IP already in CIDR notation"""
    result = normalize_cidr('192.168.1.0/24')
    assert result == '192.168.1.0/24'


def test_partial_ip_one_octet():
    """Test with one octet (/8)"""
    result = normalize_cidr('10')
    assert result == '10.0.0.0/8'


def test_partial_ip_two_octets():
    """Test with two octets (/16)"""
    result = normalize_cidr('192.168')
    assert result == '192.168.0.0/16'


def test_partial_ip_three_octets():
    """Test with three octets (/24)"""
    result = normalize_cidr('192.168.1')
    assert result == '192.168.1.0/24'


def test_network_address_normalization():
    """Test that host bits are zeroed out in network address"""
    result = normalize_cidr('192.168.1.100/24')
    assert result == '192.168.1.0/24'


def test_invalid_octet_too_high():
    """Test with octet value > 255"""
    result = normalize_cidr('192.168.1.256')
    assert result is None


def test_invalid_octet_negative():
    """Test with negative octet"""
    result = normalize_cidr('192.168.1.-1')
    assert result is None


def test_invalid_non_numeric():
    """Test with letters"""
    result = normalize_cidr('192.168.1.abc')
    assert result is None


def test_empty_string():
    """Test with empty string"""
    result = normalize_cidr('')
    assert result is None


def test_invalid_cidr_suffix():
    """Test with invalid CIDR suffix"""
    result = normalize_cidr('192.168.1.0/33')
    assert result is None


def test_localhost():
    """Test with localhost address"""
    result = normalize_cidr('127.0.0.1')
    assert result == '127.0.0.1/32'


def test_zero_network():
    """Test with all zeros"""
    result = normalize_cidr('0.0.0.0')
    assert result == '0.0.0.0/32'


def test_broadcast_address():
    """Test with broadcast address"""
    result = normalize_cidr('255.255.255.255')
    assert result == '255.255.255.255/32'


def test_class_a_network():
    """Test Class A network"""
    result = normalize_cidr('10.0.0.0/8')
    assert result == '10.0.0.0/8'


def test_class_b_network():
    """Test Class B network"""
    result = normalize_cidr('172.16.0.0/16')
    assert result == '172.16.0.0/16'


def test_class_c_network():
    """Test Class C network"""
    result = normalize_cidr('192.168.0.0/24')
    assert result == '192.168.0.0/24'


def test_single_zero_octet():
    """Test with just 0"""
    result = normalize_cidr('0')
    assert result == '0.0.0.0/8'


def test_mixed_valid_octets():
    """Test with various valid octet values"""
    result = normalize_cidr('172.31.255.0/24')
    assert result == '172.31.255.0/24'


def test_partial_with_trailing_zeros():
    """Test partial IP that gets padded with 0s"""
    result = normalize_cidr('192')
    assert result == '192.0.0.0/8'
