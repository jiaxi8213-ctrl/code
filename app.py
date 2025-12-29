"""
WAF Flask应用主入口

提供：
- Flask应用初始化
- 中间件注册
- 基础路由定义
- 统一错误处理
- 日志记录器初始化

Usage:
    python app.py
"""

import os
import sys
import logging
from flask import Flask, request, jsonify, g

# 添加src目录到Python路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import (
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, FLASK_SECRET_KEY,
    LOG_DIR, LOG_LEVEL, BLOCK_MESSAGE, MAX_REQUEST_SIZE
)
from src.core.interceptor import RequestInterceptor
from src.core.parser import RequestParser
from src.core.normalizer import RequestNormalizer
from src.rules.rules_manager import RulesManager
from src.utils.logger import WafLogger, setup_logger


def create_app() -> Flask:
    """
    创建并配置Flask应用
    
    Returns:
        配置好的Flask应用实例
    """
    # 初始化日志
    logger = WafLogger()
    waf_logger = WafLogger.get_logger(__name__)
    
    # 创建Flask应用
    app = Flask(__name__)
    
    # 配置应用
    app.config['SECRET_KEY'] = FLASK_SECRET_KEY
    app.config['MAX_CONTENT_LENGTH'] = MAX_REQUEST_SIZE
    
    # 初始化组件
    parser = RequestParser()
    normalizer = RequestNormalizer()
    rules_manager = RulesManager()
    
    # 创建拦截器
    interceptor = RequestInterceptor(app, enabled=True)
    interceptor.set_rules_engine(rules_manager)
    
    # 注册中间件到应用
    interceptor.init_app(app)
    
    # ============== 统一错误处理 ==============
    
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            'error': 'Bad Request',
            'message': str(error.description) if hasattr(error, 'description') else 'Invalid request'
        }), 400
    
    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({
            'error': 'Forbidden',
            'message': BLOCK_MESSAGE
        }), 403
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            'error': 'Not Found',
            'message': 'The requested resource was not found'
        }), 404
    
    @app.errorhandler(405)
    def method_not_allowed(error):
        return jsonify({
            'error': 'Method Not Allowed',
            'message': f'The method {request.method} is not allowed for this endpoint'
        }), 405
    
    @app.errorhandler(413)
    def request_too_large(error):
        return jsonify({
            'error': 'Payload Too Large',
            'message': 'Request body is too large'
        }), 413
    
    @app.errorhandler(500)
    def internal_error(error):
        waf_logger.error(f"Internal server error: {str(error)}", exc_info=True)
        return jsonify({
            'error': 'Internal Server Error',
            'message': 'An unexpected error occurred'
        }), 500
    
    # ============== 请求日志记录 ==============
    
    @app.after_request
    def log_request(response):
        """记录每个请求的日志"""
        try:
            if hasattr(g, 'request_info') and g.request_info:
                request_info = g.request_info
                duration = 0.0
                if hasattr(g, 'request_start_time'):
                    duration = __import__('time').time() - g.request_start_time
                
                WafLogger.log_request(
                    method=request_info.method,
                    path=request_info.path,
                    ip=request_info.client_ip,
                    status_code=response.status_code,
                    duration=duration,
                    blocked=response.status_code == 403
                )
        except Exception:
            pass
        
        return response
    
    # ============== 基础路由 ==============
    
    @app.route('/', methods=['GET'])
    def index():
        """首页/健康检查"""
        return jsonify({
            'status': 'healthy',
            'service': 'WAF',
            'version': '1.0.0',
            'endpoints': {
                'health': '/health',
                'info': '/info',
                'test': '/test',
            }
        })
    
    @app.route('/health', methods=['GET'])
    def health_check():
        """健康检查端点"""
        return jsonify({
            'status': 'healthy',
            'timestamp': __import__('datetime').datetime.now().isoformat()
        })
    
    @app.route('/info', methods=['GET'])
    def info():
        """获取WAF信息"""
        return jsonify({
            'name': 'WAF - Web Application Firewall',
            'version': '1.0.0',
            'description': 'Python-based Web Application Firewall with request interception and parsing',
            'enabled_rules': len([r for r in rules_manager.list_rules(enabled_only=True) 
                                 if r.action.value != 'log']),
            'parser_enabled': True,
            'normalizer_enabled': True,
        })
    
    # ============== 测试路由 ==============
    
    @app.route('/test', methods=['GET', 'POST', 'PUT', 'DELETE'])
    def test_endpoint():
        """测试端点 - 用于测试WAF功能"""
        return jsonify({
            'message': 'Test endpoint response',
            'method': request.method,
            'path': request.path,
            'query': request.args.to_dict(),
            'headers': {k: v for k, v in request.headers if k.lower() != 'cookie'},
            'client_ip': request.remote_addr,
        })
    
    @app.route('/test/json', methods=['POST'])
    def test_json():
        """测试JSON请求解析"""
        if not request.is_json:
            return jsonify({'error': 'Request must be JSON'}), 400
        
        data = request.get_json()
        return jsonify({
            'message': 'JSON request received',
            'data': data,
            'parsed': True
        })
    
    @app.route('/test/form', methods=['POST'])
    def test_form():
        """测试表单请求解析"""
        return jsonify({
            'message': 'Form request received',
            'form': request.form.to_dict()
        })
    
    @app.route('/test/blocked', methods=['GET'])
    def test_blocked():
        """测试阻止响应"""
        return jsonify({'message': 'This should be blocked'}), 200
    
    # ============== 调试路由（开发环境） ==============
    
    @app.route('/debug/request', methods=['GET', 'POST'])
    def debug_request():
        """调试端点 - 显示请求信息"""
        parser_result = parser.parse(request)
        normalized = normalizer.normalize(parser_result)
        
        return jsonify({
            'raw_request': {
                'method': request.method,
                'path': request.path,
                'headers': dict(request.headers),
                'cookies': dict(request.cookies),
            },
            'parsed': parser_result.to_dict(),
            'normalized': normalized.to_dict(),
            'threats': normalized.threats,
        })
    
    # ============== 规则管理路由 ==============
    
    @app.route('/rules', methods=['GET'])
    def list_rules():
        """列出所有规则"""
        rules = rules_manager.list_rules()
        return jsonify({
            'rules': [r.to_dict() for r in rules],
            'count': len(rules)
        })
    
    @app.route('/rules/<rule_name>/enable', methods=['POST'])
    def enable_rule(rule_name):
        """启用规则"""
        if rules_manager.enable_rule(rule_name, True):
            return jsonify({'message': f'Rule {rule_name} enabled'})
        return jsonify({'error': f'Rule {rule_name} not found'}), 404
    
    @app.route('/rules/<rule_name>/disable', methods=['POST'])
    def disable_rule(rule_name):
        """禁用规则"""
        if rules_manager.enable_rule(rule_name, False):
            return jsonify({'message': f'Rule {rule_name} disabled'})
        return jsonify({'error': f'Rule {rule_name} not found'}), 404
    
    waf_logger.info("WAF application initialized")
    
    return app


# 创建应用实例
app = create_app()


if __name__ == '__main__':
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║                    WAF - Web Application Firewall             ║
║                                                              ║
║  Starting application...                                     ║
║  Host: {FLASK_HOST:<47}║
║  Port: {FLASK_PORT:<47}║
║  Debug: {str(FLASK_DEBUG):<45}║
║                                                              ║
║  Endpoints:                                                  ║
║    - http://{FLASK_HOST}:{FLASK_PORT}/                             ║
║    - http://{FLASK_HOST}:{FLASK_PORT}/health                       ║
║    - http://{FLASK_HOST}:{FLASK_PORT}/info                         ║
║    - http://{FLASK_HOST}:{FLASK_PORT}/test                         ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    app.run(
        host=FLASK_HOST,
        port=FLASK_PORT,
        debug=FLASK_DEBUG
    )
