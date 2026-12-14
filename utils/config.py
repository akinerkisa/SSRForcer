"""
Configuration settings for SSRForcer
"""
import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Configuration class"""
    
    # OOB Service Configuration
    OOB_DOMAIN = os.getenv('OOB_DOMAIN', 'your-domain.com')
    OOB_SERVER_PORT = int(os.getenv('OOB_SERVER_PORT', '8080'))
    
    # Request Configuration
    MAX_CONCURRENT_REQUESTS = int(os.getenv('MAX_CONCURRENT_REQUESTS', '50'))
    REQUEST_TIMEOUT = int(os.getenv('REQUEST_TIMEOUT', '10'))
    RATE_LIMIT_DELAY = float(os.getenv('RATE_LIMIT_DELAY', '0.1'))
    
    # SSRF Detection
    SSRF_KEYWORDS = [
        'url', 'uri', 'redirect', 'dest', 'destination',
        'callback', 'endpoint', 'image', 'file', 'path',
        'link', 'href', 'source', 'target', 'next',
        'return', 'returnTo', 'return_to', 'continue',
        'goto', 'forward', 'forwardTo', 'redirectTo'
    ]
    
    # Internal IP ranges
    INTERNAL_IP_RANGES = [
        '127.0.0.1',
        'localhost',
        '0.0.0.0',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',  # Link-local
    ]
    
    # Cloud Metadata Endpoints
    CLOUD_METADATA_ENDPOINTS = {
        'aws': 'http://169.254.169.254/latest/meta-data/',
        'azure': 'http://169.254.169.254/metadata/instance?api-version=2021-02-01',
        'gcp': 'http://metadata.google.internal/computeMetadata/v1/',
        'alibaba': 'http://100.100.100.200/latest/meta-data/',
        'digitalocean': 'http://169.254.169.254/metadata/v1/',
    }
    
    # User Agent
    USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    # Logging
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO').upper()
