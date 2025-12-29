"""
请求拦截器模块
提供Flask中间件和请求拦截功能
"""

from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import request

from config import config
from src.core.parser import parse_request
from src.core.normalizer import normalize_request, RequestNormalizer
from src.utils.logger import waf_logger


class WAFInterceptor:
    """
    WAF请求拦截器
    
    功能：
    - Flask中间件实现
    - 拦截所有HTTP请求
    - 记录请求元信息
    - 实现请求/响应的hook点
    """
    
    def __init__(self, app=None):
        """
        初始化拦截器
        
        Args:
            app: Flask应用实例（可选）
        """
        self.app = app
        self._before_request_handlers: List[Callable] = []
        self._after_request_handlers: List[Callable] = []
        self._error_handlers: List[Callable] = []
        
        # 如果提供了app，自动注册
        if app is not None:
            self.init_app(app)
    
    def init_app(self, app):
        """
        初始化Flask应用
        
        Args:
            app: Flask应用实例
        """
        self.app = app
        
        # 注册before_request处理器
        app.before_request(self._before_request)
        
        # 注册after_request处理器
        app.after_request(self._after_request)
        
        # 注册错误处理器
        app.errorhandler(403)(self._forbidden_handler)
        app.errorhandler(400)(self._bad_request_handler)
        app.errorhandler(Exception)(self._exception_handler)
    
    def _before_request(self):
        """
        请求前处理函数
        
        由Flask自动调用
        """
        # 排除特定路径
        if self._should_skip():
            return None
        
        try:
            # 解析请求
            request_info = parse_request(request)
            
            # 规范化请求
            normalizer = RequestNormalizer()
            normalized_data, notes = normalizer.normalize(request_info)
            
            # 检测威胁
            threats = normalizer.detect_threats(request_info)
            
            # 存储请求信息到g对象
            from flask import g
            g.waf_request_info = request_info
            g.waf_normalized_data = normalized_data
            g.waf_threats = threats
            g.waf_normalization_notes = notes
            
            # 调用before_request handlers
            for handler in self._before_request_handlers:
                result = handler(request_info, normalized_data)
                if result is not None:
                    return result
            
            # 检查是否需要阻止请求
            if self._check_block(normalized_data, threats):
                return self._block_request(request_info, normalized_data, threats)
            
            return None
            
        except Exception as e:
            waf_logger.exception("请求预处理错误", error=str(e))
            return None
    
    def _after_request(self, response):
        """
        请求后处理函数
        
        Args:
            response: Flask响应对象
            
        Returns:
            response: 处理后的响应对象
        """
        # 排除特定路径
        if self._should_skip():
            return response
        
        try:
            from flask import g
            
            request_info = getattr(g, 'waf_request_info', None)
            normalized_data = getattr(g, 'waf_normalized_data', None)
            
            # 调用after_request handlers
            for handler in self._after_request_handlers:
                response = handler(request_info, normalized_data, response)
            
            # 记录请求日志
            if request_info and normalized_data:
                waf_logger.log_request(
                    request_info.to_dict() if hasattr(request_info, 'to_dict') 
                        else request_info,
                    action="processed",
                    blocked=False
                )
            
        except Exception as e:
            waf_logger.exception("请求后处理错误", error=str(e))
        
        return response
    
    def _should_skip(self) -> bool:
        """
        检查是否应该跳过WAF处理
        
        Returns:
            bool: 是否跳过
        """
        from flask import request
        return request.path in config.EXCLUDE_PATHS
    
    def _check_block(self, data: Dict[str, Any], threats: Dict[str, List[str]]) -> bool:
        """
        检查是否应该阻止请求
        
        Args:
            data: 规范化后的请求数据
            threats: 检测到的威胁列表
            
        Returns:
            bool: 是否应该阻止
        """
        # 检查是否有威胁
        total_threats = sum(len(t) for t in threats.values())
        return total_threats > 0
    
    def _block_request(self, request_info, data: Dict[str, Any], threats: Dict[str, List[str]]):
        """
        阻止请求
        
        Args:
            request_info: 原始请求信息
            data: 规范化后的请求数据
            threats: 检测到的威胁列表
            
        Returns:
            Flask响应对象
        """
        from flask import jsonify, g
        
        # 记录阻止的请求
        waf_logger.warning("请求被阻止", 
            ip=data.get('client_ip', 'unknown'),
            path=data.get('path', '/'),
            threats=threats
        )
        
        # 记录到g对象
        g.waf_blocked = True
        g.waf_block_reasons = threats
        
        # 返回403响应
        response = jsonify({
            "error": "Forbidden",
            "message": config.BLOCK_RESPONSE_MESSAGE,
            "threats": threats
        })
        response.status_code = config.BLOCK_STATUS_CODE
        return response
    
    def _forbidden_handler(self, error):
        """
        403错误处理器
        """
        from flask import jsonify, g
        
        response = jsonify({
            "error": "Forbidden",
            "message": config.BLOCK_RESPONSE_MESSAGE,
        })
        response.status_code = 403
        return response
    
    def _bad_request_handler(self, error):
        """
        400错误处理器
        """
        from flask import jsonify
        
        response = jsonify({
            "error": "Bad Request",
            "message": str(error.description) if hasattr(error, 'description') else "Invalid request"
        })
        response.status_code = 400
        return response
    
    def _exception_handler(self, error):
        """
        异常处理器
        """
        from flask import jsonify
        
        waf_logger.exception("未处理的异常", error=str(error))
        
        response = jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred"
        })
        response.status_code = 500
        return response
    
    def before_request(self, func: Callable) -> Callable:
        """
        添加before_request处理器装饰器
        
        Args:
            func: 处理函数，接收(request_info, normalized_data)
            
        Returns:
            装饰器函数
        """
        @wraps(func)
        def wrapper(*args, **kwargs):
            return func(*args, **kwargs)
        
        self._before_request_handlers.append(func)
        return wrapper
    
    def after_request(self, func: Callable) -> Callable:
        """
        添加after_request处理器装饰器
        
        Args:
            func: 处理函数，接收(request_info, normalized_data, response)
            
        Returns:
            装饰器函数
        """
        @wraps(func)
        def wrapper(*args, **kwargs):
            return func(*args, **kwargs)
        
        self._after_request_handlers.append(func)
        return wrapper


def require_waf_check(func: Callable) -> Callable:
    """
    装饰器：确保请求经过WAF检查
    
    使用方法:
        @app.route('/api/endpoint')
        @require_waf_check
        def my_endpoint():
            ...
    
    Args:
        func: 被装饰的函数
        
    Returns:
        装饰器函数
    """
    @wraps(func)
    def wrapper(*args, **kwargs):
        from flask import g
        
        # 检查是否有WAF处理的数据
        if not hasattr(g, 'waf_normalized_data'):
            # 手动执行解析和规范化
            request_info = parse_request(request)
            normalizer = RequestNormalizer()
            normalized_data, notes = normalizer.normalize(request_info)
            g.waf_request_info = request_info
            g.waf_normalized_data = normalized_data
            g.waf_normalization_notes = notes
            
            # 检测威胁
            threats = normalizer.detect_threats(request_info)
            g.waf_threats = threats
            
            # 如果有威胁，拒绝请求
            if any(threats.values()):
                return {
                    "error": "Forbidden",
                    "message": "Request blocked by WAF",
                    "threats": threats
                }, 403
        
        return func(*args, **kwargs)
    
    return wrapper
