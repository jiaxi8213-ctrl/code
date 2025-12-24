import json
from datetime import datetime
from flask import request

def parse_request(req):
    """
    Parses a Flask request object and returns a structured dictionary.
    
    Args:
        req: The Flask request object.
        
    Returns:
        dict: A dictionary containing structured request information.
    """
    try:
        # Extract basic info
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        remote_ip = req.remote_addr
        method = req.method
        url = req.url
        path = req.path
        
        # Extract headers
        headers = dict(req.headers)
        
        # Extract query parameters
        params = dict(req.args)
        
        # Extract cookies
        cookies = dict(req.cookies)
        
        # Extract body (handling different content types)
        body = None
        if req.is_json:
            try:
                body = req.get_json()
            except Exception:
                body = req.get_data(as_text=True)
        elif req.form:
            body = dict(req.form)
        else:
            body = req.get_data(as_text=True)
            
        return {
            'url': url,
            'method': method,
            'path': path,
            'params': params,
            'headers': headers,
            'body': body,
            'cookies': cookies,
            'remote_ip': remote_ip,
            'timestamp': timestamp
        }
    except Exception as e:
        # Basic error handling for parsing failures
        return {
            'error': f"Failed to parse request: {str(e)}",
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
