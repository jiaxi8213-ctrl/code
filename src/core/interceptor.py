"""
HTTP请求拦截器模块

提供Flask中间件和装饰器，用于拦截和记录所有HTTP请求。

功能：
- 请求元信息记录（IP、时间、路径等）
- 请求/响应的hook点
- 流量控制
"""

import time
import logging
from functools import wraps
from typing import Callable, Optional, Dict, Any
from flask import Flask, request, g, Response

from .parser import RequestParser, RequestInfo
from .normalizer import RequestNormalizer
from ..utils.logger import WafLogger

logger = WafLogger.get_logger(__name__)


class RequestInterceptor:
    """
    请求拦截器类
    
    用于拦截和记录所有HTTP请求，提供统一的请求处理框架。
    
    Attributes:
        parser: RequestParser实例，用于解析请求
        normalizer: RequestNormalizer实例，用于规范化请求
        enabled: 是否启用拦截器
    """
    
    def __init__(self, app: Optional[Flask] = None, enabled: bool = True):
        """
        初始化请求拦截器
        
        Args:
            app: Flask应用实例
            enabled: 是否启用拦截器
        """
        self.parser = RequestParser()
        self.normalizer = RequestNormalizer()
        self.enabled = enabled
        self._rules_engine = None
        
        if app is not None:
            self.init_app(app)
    
    def init_app(self, app: Flask) -> None:
        """
        初始化Flask应用集成
        
        Args:
            app: Flask应用实例
        """
        app.before_request(self._before_request)
        app.after_request(self._after_request)
        app.teardown_request(self._teardown_request)
        logger.info("Request interceptor initialized for Flask app")
    
    def set_rules_engine(self, rules_engine) -> None:
        """
        设置规则引擎
        
        Args:
            rules_engine: 规则引擎实例
        """
        self._rules_engine = rules_engine
    
    def _before_request(self) -> Optional[Response]:
        """
        请求处理前置hook
        
        在每个请求处理之前执行：
        1. 解析请求信息
        2. 规范化请求
        3. 执行规则检查
        4. 决定是否允许请求继续
        
        Returns:
            如果请求被阻止，返回响应对象；否则返回None
        """
        if not self.enabled:
            return None
        
        start_time = time.time()
        
        # 记录请求开始时间
        g.request_start_time = start_time
        
        try:
            # 解析请求信息
            request_info = self.parser.parse(request)
            
            # 规范化请求
            normalized_info = self.normalizer.normalize(request_info)
            
            # 存储到g对象供后续使用
            g.request_info = request_info
            g.normalized_request = normalized_info
            
            # 执行规则检查
            if self._rules_engine:
                result = self._rules_engine.check(normalized_info)
                if result.blocked:
                    logger.warning(
                        f"Request blocked: {request_info.path} from {request_info.client_ip}"
                    )
                    return self._create_block_response(result)
            
            logger.debug(
                f"Request: {request.method} {request.path} from {request_info.client_ip}"
            )
            return None
            
        except Exception as e:
            logger.error(f"Error in before_request: {str(e)}")
            return None
    
    def _after_request(self, response: Response) -> Response:
        """
        请求处理后置hook
        
        在每个请求处理之后执行：
        1. 记录响应信息
        2. 计算请求耗时
        
        Args:
            response: 响应对象
            
        Returns:
            响应对象
        """
        if not self.enabled:
            return response
        
        try:
            # 计算请求耗时
            if hasattr(g, 'request_start_time'):
                elapsed = time.time() - g.request_start_time
                response.headers['X-Request-Duration'] = f'{elapsed:.4f}s'
                logger.debug(f"Request completed in {elapsed:.4f}s: {request.method} {request.path}")
        except Exception as e:
            logger.error(f"Error in after_request: {str(e)}")
        
        return response
    
    def _teardown_request(self, exception: Optional[Exception]) -> None:
        """
        请求结束时清理
        
        Args:
            exception: 请求过程中发生的异常
        """
        if exception:
            logger.error(f"Request error: {str(exception)}", exc_info=True)
    
    def _create_block_response(self, result) -> Response:
        """
        创建阻止请求的响应
        
        Args:
            result: 规则检查结果
            
        Returns:
            Flask响应对象
        """
        from flask import jsonify
        
        response_data = {
            'error': 'Forbidden',
            'message': result.message or 'Request blocked by WAF',
            'rule': result.rule_name if hasattr(result, 'rule_name') else 'unknown',
        }
        
        response = jsonify(response_data)
        response.status_code = 403
        return response
    
    def exempt(self, route: str) -> Callable:
        """
        装饰器：免除特定路由的拦截
        
        Args:
            route: 要免除的路由（支持精确匹配）
            
        Returns:
            装饰器函数
        """
        def decorator(f: Callable) -> Callable:
            @wraps(f)
            def decorated_function(*args, **kwargs):
                return f(*args, **kwargs)
            decorated_function._waf_exempt = True
            return decorated_function
        return decorator


class InterceptorMiddleware:
    """
    拦截器中间件类
    
    提供中间件模式的请求处理接口。
    
    Attributes:
        interceptors: 拦截器列表
    """
    
    def __init__(self):
        self.interceptors = []
    
    def add_interceptor(self, interceptor: RequestInterceptor, priority: int = 100) -> None:
        """
        添加拦截器
        
        Args:
            interceptor: 拦截器实例
            priority: 优先级（数值越小优先级越高）
        """
        self.interceptors.append((priority, interceptor))
        self.interceptors.sort(key=lambda x: x[0])
    
    def process_request(self, request) -> Dict[str, Any]:
        """
        处理请求
        
        Args:
            request: Flask请求对象
            
        Returns:
            处理结果字典
        """
        results = {}
        for priority, interceptor in self.interceptors:
            if hasattr(interceptor, 'enabled') and interceptor.enabled:
                result = interceptor._before_request()
                if result is not None:
                    results['blocked'] = True
                    results['response'] = result
                    break
        return results
    
    def process_response(self, request, response) -> Response:
        """
        处理响应
        
        Args:
            request: Flask请求对象
            response: Flask响应对象
            
        Returns:
            处理后的响应对象
        """
        for priority, interceptor in self.interceptors:
            if hasattr(interceptor, 'enabled') and interceptor.enabled:
                response = interceptor._after_request(response)
        return response
