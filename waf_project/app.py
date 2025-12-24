import logging
from flask import Flask, jsonify, request
from config import Config
from interceptor import WAFInterceptor

def create_app():
    """Factory function to create the Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # Configure logging based on config
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        filename=app.config.get('LOG_FILE')
    )
    # Also log to console
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
    logging.getLogger().addHandler(console_handler)

    # Initialize WAF Interceptor
    WAFInterceptor(app)

    @app.route('/test', methods=['GET', 'POST'])
    def test_route():
        """
        A test route that demonstrates GET and POST data handling.
        """
        if request.method == 'GET':
            return jsonify({
                'message': 'GET request received',
                'params': dict(request.args)
            })
        elif request.method == 'POST':
            # Handle both JSON and form data
            data = request.get_json(silent=True) or dict(request.form)
            return jsonify({
                'message': 'POST request received',
                'received_data': data
            })

    @app.route('/')
    def index():
        return jsonify({'status': 'WAF protected application is running'})

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
