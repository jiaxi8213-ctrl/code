import os

class Config:
    """WAF Configuration class."""
    DEBUG = True
    HOST = '0.0.0.0'
    PORT = 5000
    
    # Log configuration
    LOG_FILE = 'waf_access.log'
    
    # Other WAF settings can be added here
