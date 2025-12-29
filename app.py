"""
Flask应用主入口
WAF（Web Application Firewall）项目
"""

import os
from flask import Flask, request, jsonify, g

from config import config
from src.core import WAFInterceptor, parse_request, normalize_request
from src.rules import rules_manager
from src.utils.logger import waf_logger


def create_app() -> Flask:
    """
    创建并配置Flask应用
    
    Returns:
        Flask: 配置好的Flask应用实例
    """
    # 创建Flask应用
    app = Flask(__name__)
    
    # 配置应用
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["DEBUG"] = config.DEBUG
    app.config["TESTING"] = config.TESTING
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH
    
    # 初始化WAF拦截器
    interceptor = WAFInterceptor(app)
    
    # 注册路由
    register_routes(app)
    
    # 注册错误处理器
    register_error_handlers(app)
    
    return app


def register_routes(app: Flask):
    """
    注册应用路由
    
    Args:
        app: Flask应用实例
    """
    
    @app.route("/health", methods=["GET"])
    def health_check():
        """
        健康检查端点
        用于负载均衡器和监控系统检查应用状态
        """
        return jsonify({
            "status": "healthy",
            "service": config.APP_NAME,
            "version": config.APP_VERSION
        })
    
    @app.route("/ping", methods=["GET"])
    def ping():
        """
        Ping端点
        简单的存活检查
        """
        return "PONG"
    
    @app.route("/", methods=["GET"])
    def index():
        """
        根路由
        显示服务信息和WAF状态
        """
        return jsonify({
            "service": config.APP_NAME,
            "version": config.APP_VERSION,
            "status": "running",
            "endpoints": {
                "health": "/health",
                "ping": "/ping",
                "api": "/api"
            }
        })
    
    @app.route("/api", methods=["GET"])
    def api_info():
        """
        API信息端点
        """
        return jsonify({
            "name": f"{config.APP_NAME} API",
            "version": "v1",
            "description": "Web Application Firewall API"
        })
    
    @app.route("/api/test", methods=["GET", "POST", "PUT", "DELETE"])
    def api_test():
        """
        测试端点
        用于测试WAF功能
        """
        from flask import g
        
        # 获取WAF处理的信息
        request_info = getattr(g, 'waf_request_info', None)
        normalized_data = getattr(g, 'waf_normalized_data', None)
        threats = getattr(g, 'waf_threats', [])
        
        response_data = {
            "message": "Request received successfully",
            "method": request.method,
            "path": request.path,
            "waf": {
                "enabled": True,
                "threats_detected": len([t for t in (threats.values() if isinstance(threats, dict) else []) if t]) > 0,
                "threats": threats if isinstance(threats, dict) else {},
            }
        }
        
        if normalized_data:
            response_data["normalized"] = {
                "path": normalized_data.get("path"),
                "query_params": normalized_data.get("query_params"),
            }
        
        return jsonify(response_data)
    
    @app.route("/api/rules", methods=["GET"])
    def api_rules():
        """
        获取所有规则列表
        """
        return jsonify(rules_manager.to_dict())
    
    @app.route("/api/rules/<rule_name>/enable", methods=["POST"])
    def enable_rule(rule_name: str):
        """
        启用指定规则
        """
        if rules_manager.enable_rule(rule_name):
            return jsonify({"success": True, "message": f"Rule {rule_name} enabled"})
        return jsonify({"success": False, "message": f"Rule {rule_name} not found"}), 404
    
    @app.route("/api/rules/<rule_name>/disable", methods=["POST"])
    def disable_rule(rule_name: str):
        """
        禁用指定规则
        """
        if rules_manager.disable_rule(rule_name):
            return jsonify({"success": True, "message": f"Rule {rule_name} disabled"})
        return jsonify({"success": False, "message": f"Rule {rule_name} not found"}), 404
    
    @app.route("/api/request/info", methods=["GET", "POST"])
    def api_request_info():
        """
        获取当前请求的详细信息
        展示WAF解析后的请求数据
        """
        from flask import g
        
        request_info = getattr(g, 'waf_request_info', None)
        normalized_data = getattr(g, 'waf_normalized_data', None)
        
        if request_info:
            info = request_info.to_dict() if hasattr(request_info, 'to_dict') else request_info
            return jsonify({
                "original_request": info,
                "normalized_data": normalized_data,
                "client_ip": info.get("client_ip", "unknown"),
                "headers": info.get("headers", {}),
            })
        
        # 如果没有经过WAF处理，手动解析
        parsed = parse_request(request)
        normalized, notes = normalize_request(parsed)
        
        return jsonify({
            "parsed": parsed.to_dict() if hasattr(parsed, 'to_dict') else parsed,
            "normalized": normalized,
            "normalization_notes": notes,
        })


def register_error_handlers(app: Flask):
    """
    注册统一错误处理器
    
    Args:
        app: Flask应用实例
    """
    
    @app.errorhandler(404)
    def not_found(error):
        """404错误处理器"""
        return jsonify({
            "error": "Not Found",
            "message": "The requested resource was not found"
        }), 404
    
    @app.errorhandler(405)
    def method_not_allowed(error):
        """405错误处理器"""
        return jsonify({
            "error": "Method Not Allowed",
            "message": f"The method {request.method} is not allowed for this endpoint"
        }), 405
    
    @app.errorhandler(413)
    def request_too_large(error):
        """413错误处理器"""
        return jsonify({
            "error": "Request Entity Too Large",
            "message": "The request data is too large"
        }), 413
    
    @app.errorhandler(500)
    def internal_error(error):
        """500错误处理器"""
        waf_logger.exception("Internal server error", error=str(error))
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred"
        }), 500


# 创建应用实例
app = create_app()


if __name__ == "__main__":
    waf_logger.info(f"Starting {config.APP_NAME} v{config.APP_VERSION}")
    waf_logger.info(f"Listening on {config.HOST}:{config.PORT}")
    
    app.run(
        host=config.HOST,
        port=config.PORT,
        debug=config.DEBUG
    )
