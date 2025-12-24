import logging
from flask import request, g
from parser import parse_request

logger = logging.getLogger(__name__)

class WAFInterceptor:
    """
    WAF Interceptor middleware to capture and record request information.
    """
    
    def __init__(self, app=None):
        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        """Register the before_request hook with the Flask app."""
        app.before_request(self.before_request)

    def before_request(self):
        """
        Hook function that runs before each request.
        Captures request information and passes it to the parser.
        """
        try:
            # Parse the incoming request
            parsed_data = parse_request(request)
            
            # Log basic information
            logger.info(f"Incoming Request: {parsed_data['method']} {parsed_data['url']} from {parsed_data['remote_ip']}")
            
            # Here we can add logic to pass parsed_data to next processing steps (like a rule engine)
            # For now, we just store it in Flask's 'g' object if we want other parts of the app to access it
            g.waf_parsed_data = parsed_data
            
        except Exception as e:
            logger.error(f"Error in WAF Interceptor: {str(e)}")
            
        # Returning None continues with the normal request handling
        return None
