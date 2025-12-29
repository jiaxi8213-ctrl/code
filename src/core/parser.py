"""
请求解析模块
提供HTTP请求的全面解析功能
"""

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union
from xml.etree import ElementTree as ET

from config import config


@dataclass
class RequestInfo:
    """
    统一的请求信息对象
    
    包含所有解析后的请求数据
    """
    # 原始请求数据
    method: str = "UNKNOWN"
    url: str = ""
    path: str = ""
    query_string: str = ""
    
    # 解析后的数据
    query_params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None
    body_raw: Optional[bytes] = None
    content_type: str = ""
    content_length: int = 0
    
    # 客户端信息
    client_ip: str = ""
    remote_addr: str = ""
    
    # 时间戳
    timestamp: str = ""
    
    # 规范化状态
    normalized: bool = False
    normalization_notes: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "method": self.method,
            "url": self.url,
            "path": self.path,
            "query_string": self.query_string,
            "query_params": self.query_params,
            "headers": self.headers,
            "cookies": self.cookies,
            "body": self.body,
            "content_type": self.content_type,
            "content_length": self.content_length,
            "client_ip": self.client_ip,
            "remote_addr": self.remote_addr,
            "timestamp": self.timestamp,
            "normalized": self.normalized,
        }


class RequestParser:
    """
    HTTP请求解析器
    
    提供完整的请求解析功能：
    - URL解析（路径、查询参数、fragment）
    - Headers解析
    - Body解析（JSON、Form、XML等）
    - Cookie解析
    - IP识别
    """
    
    # Content-Type与解析方法的映射
    CONTENT_TYPE_PARSERS = {
        "application/json": "_parse_json_body",
        "application/xml": "_parse_xml_body",
        "text/xml": "_parse_xml_body",
        "application/x-www-form-urlencoded": "_parse_form_body",
        "multipart/form-data": "_parse_multipart_body",
        "text/plain": "_parse_text_body",
        "text/html": "_parse_text_body",
    }
    
    def __init__(self, request):
        """
        初始化解析器
        
        Args:
            request: Flask请求对象
        """
        self.request = request
        self.notes = []
    
    def parse(self) -> RequestInfo:
        """
        执行完整的请求解析
        
        Returns:
            RequestInfo: 包含所有解析结果的统一对象
        """
        info = RequestInfo()
        
        # 解析基本信息
        info.method = self.request.method
        info.url = self.request.url
        info.path = self.request.path
        info.query_string = self.request.query_string.decode()
        
        # 解析查询参数
        info.query_params = self._parse_query_params()
        
        # 解析Headers
        info.headers = self._parse_headers()
        
        # 解析Content-Type（headers的key是小写的）
        info.content_type = info.headers.get("content-type", "").split(";")[0]
        
        # 解析Body
        info.body_raw = self.request.get_data()
        info.content_length = len(info.body_raw) if info.body_raw else 0
        
        if info.body_raw:
            info.body = self._parse_body(info.content_type, info.body_raw)
        
        # 解析Cookies
        info.cookies = self._parse_cookies()
        
        # 识别客户端IP
        info.client_ip = self._get_client_ip()
        info.remote_addr = self.request.remote_addr or ""
        
        # 记录时间戳
        info.timestamp = self._get_timestamp()
        
        return info
    
    def _parse_query_params(self) -> Dict[str, Any]:
        """
        解析查询参数
        
        Returns:
            Dict[str, Any]: 解析后的查询参数
        """
        params = {}
        for key, value in self.request.args.items():
            # 尝试解析为JSON或数字
            parsed_value = self._try_parse_value(value)
            params[key] = parsed_value
        return params
    
    def _try_parse_value(self, value: str) -> Any:
        """
        尝试解析字符串值为JSON或数字
        
        Args:
            value: 原始字符串值
            
        Returns:
            解析后的值
        """
        # 尝试JSON解析
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            pass
        
        # 尝试数字解析
        try:
            if "." in value:
                return float(value)
            return int(value)
        except ValueError:
            pass
        
        # 返回原始字符串
        return value
    
    def _parse_headers(self) -> Dict[str, str]:
        """
        解析HTTP请求头
        
        Returns:
            Dict[str, str]: 请求头字典（键为小写）
        """
        headers = {}
        
        # 获取headers，兼容不同格式
        raw_headers = getattr(self.request, 'headers', [])
        
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                headers[key.lower()] = value
        elif isinstance(raw_headers, list):
            for key, value in raw_headers:
                headers[key.lower()] = value
        else:
            # 尝试直接迭代
            try:
                for key, value in raw_headers:
                    headers[key.lower()] = value
            except (TypeError, ValueError):
                pass
        
        return headers
    
    def _parse_cookies(self) -> Dict[str, str]:
        """
        解析Cookie
        
        Returns:
            Dict[str, str]: Cookie字典
        """
        cookies = {}
        
        # 获取Cookie头，兼容列表和字典格式
        cookie_header = ""
        headers = getattr(self.request, 'headers', [])
        if isinstance(headers, dict):
            cookie_header = headers.get("Cookie", "") or headers.get("cookie", "")
        elif isinstance(headers, list):
            for key, value in headers:
                if key.lower() == "cookie":
                    cookie_header = value
                    break
        
        if cookie_header:
            for part in cookie_header.split(";"):
                part = part.strip()
                if "=" in part:
                    key, value = part.split("=", 1)
                    cookies[key.strip()] = urllib.parse.unquote(value.strip())
        
        return cookies
    
    def _get_client_ip(self) -> str:
        """
        识别真实客户端IP
        
        支持从X-Forwarded-For等代理头中提取真实IP
        
        Returns:
            str: 客户端IP地址
        """
        # 获取headers，兼容列表和字典格式
        headers = getattr(self.request, 'headers', {})
        
        # 首先检查代理头
        for header in config.PROXY_HEADERS:
            proxy_value = None
            
            if isinstance(headers, dict):
                proxy_value = headers.get(header) or headers.get(header.lower())
            elif isinstance(headers, list):
                for key, value in headers:
                    if key == header or key.lower() == header.lower():
                        proxy_value = value
                        break
            
            if proxy_value:
                # X-Forwarded-For格式: client, proxy1, proxy2
                if "," in proxy_value:
                    # 取第一个（非内部代理）
                    client_ip = proxy_value.split(",")[0].strip()
                else:
                    client_ip = proxy_value.strip()
                
                # 验证IP格式
                if self._is_valid_ip(client_ip):
                    return client_ip
        
        # 使用remote_addr作为后备
        if self.request.remote_addr:
            return self.request.remote_addr
        
        return "unknown"
    
    def _is_valid_ip(self, ip: str) -> bool:
        """
        验证IP格式
        
        Args:
            ip: IP地址字符串
            
        Returns:
            bool: 是否为有效IP
        """
        # IPv4
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, ip):
            parts = ip.split(".")
            return all(0 <= int(p) <= 255 for p in parts)
        
        # IPv6 (简化验证)
        ipv6_pattern = r'^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$'
        if re.match(ipv6_pattern, ip):
            return True
        
        return False
    
    def _parse_body(self, content_type: str, body: bytes) -> Any:
        """
        根据Content-Type解析请求体
        
        Args:
            content_type: Content-Type头
            body: 原始请求体字节
            
        Returns:
            解析后的请求体
        """
        # 检查是否为空
        if not body:
            return None
        
        # 查找对应的解析方法
        parser_method = self.CONTENT_TYPE_PARSERS.get(content_type)
        
        if parser_method:
            return getattr(self, parser_method)(body)
        
        # 默认尝试JSON解析，失败则返回原始文本
        try:
            return json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return body.decode("utf-8", errors="replace")
    
    def _parse_json_body(self, body: bytes) -> Any:
        """解析JSON格式的请求体"""
        try:
            return json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            self.notes.append(f"JSON解析警告: {str(e)}")
            return body.decode("utf-8", errors="replace")
    
    def _parse_xml_body(self, body: bytes) -> Any:
        """解析XML格式的请求体"""
        try:
            return ET.fromstring(body)
        except ET.ParseError as e:
            self.notes.append(f"XML解析警告: {str(e)}")
            return body.decode("utf-8", errors="replace")
    
    def _parse_form_body(self, body: bytes) -> Dict[str, Any]:
        """解析URL编码表单数据"""
        try:
            decoded = body.decode("utf-8")
            params = {}
            for part in decoded.split("&"):
                if "=" in part:
                    key, value = part.split("=", 1)
                    key = urllib.parse.unquote(key)
                    value = urllib.parse.unquote(value)
                    params[key] = self._try_parse_value(value)
            return params
        except UnicodeDecodeError:
            self.notes.append("表单解析失败: 编码错误")
            return {}
    
    def _parse_multipart_body(self, body: bytes) -> Dict[str, Any]:
        """
        解析multipart/form-data
        
        注意: 简化实现，Flask的request.form已处理大部分情况
        """
        # Flask已自动解析multipart表单
        return dict(self.request.form) if self.request.form else {}
    
    def _parse_text_body(self, body: bytes) -> str:
        """解析纯文本格式的请求体"""
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            return body.decode("utf-8", errors="replace")
    
    def _get_timestamp(self) -> str:
        """获取当前时间戳"""
        from datetime import datetime
        return datetime.now().isoformat()


def parse_request(request) -> RequestInfo:
    """
    便捷的请求解析函数
    
    Args:
        request: Flask请求对象
        
    Returns:
        RequestInfo: 解析后的请求信息
    """
    parser = RequestParser(request)
    return parser.parse()
