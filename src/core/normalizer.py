"""
请求规范化模块
提供HTTP请求数据的规范化处理
"""

import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple, Union

from config import config


class RequestNormalizer:
    """
    HTTP请求规范化器
    
    提供多种规范化功能：
    - URL编码规范化（处理双重编码、Unicode等）
    - 大小写规范化
    - 空白字符处理
    - 特殊字符处理
    """
    
    # 需要移除的控制字符（除\t\n\r外）
    CONTROL_CHARS = re.compile(
        r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]'
    )
    
    # SQL注入特征模式
    SQLI_PATTERN = re.compile(
        r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|TRUNCATE)\b)|"
        r"(')|(--)|(\/\*)|(\*\/)|(XP_)"
    , re.IGNORECASE)
    
    # XSS特征模式
    XSS_PATTERN = re.compile(
        r"(<script)|(javascript:)|(on\w+=)|(%3C)|(%3E)|"
        r"(<<)|(>>)|(&lt;)|(&gt;)"
    , re.IGNORECASE)
    
    def __init__(self):
        """初始化规范化器"""
        self.notes = []
    
    def normalize(self, request_info) -> Tuple[Dict[str, Any], List[str]]:
        """
        规范化请求信息
        
        Args:
            request_info: RequestInfo对象或字典
            
        Returns:
            Tuple[Dict[str, Any], List[str]]: (规范化后的数据, 规范化说明列表)
        """
        self.notes = []
        
        # 确保是字典格式
        if hasattr(request_info, 'to_dict'):
            data = request_info.to_dict()
        elif isinstance(request_info, dict):
            data = request_info.copy()
        else:
            self.notes.append("无法处理的输入类型")
            return request_info, self.notes
        
        # 规范化各个部分
        if config.NORMALIZE_URL:
            data = self._normalize_url(data)
        
        if config.NORMALIZE_CASE:
            data = self._normalize_case(data)
        
        if config.NORMALIZE_WHITESPACE:
            data = self._normalize_whitespace(data)
        
        if config.NORMALIZE_SPECIAL_CHARS:
            data = self._normalize_special_chars(data)
        
        # 标记已规范化
        data['normalized'] = True
        data['normalization_notes'] = self.notes
        
        return data, self.notes
    
    def _normalize_url(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        规范化URL
        
        处理：
        - 双重编码
        - Unicode编码
        - 路径标准化（移除./ ../）
        """
        path = data.get('path', '')
        
        if not path:
            return data
        
        try:
            # 多次解码以处理多重编码
            original_path = path
            decoded_path = path
            
            # 最多解码5次（处理多重编码）
            for _ in range(5):
                temp = urllib_parse_unquote(urllib_parse_unquote(decoded_path))
                if temp == decoded_path:
                    break
                decoded_path = temp
            
            # 处理Unicode编码 (%uXXXX)
            decoded_path = self._decode_unicode_escapes(decoded_path)
            
            # 标准化路径（移除./ ../）
            normalized_path = self._normalize_path(decoded_path)
            
            if normalized_path != original_path:
                self.notes.append(f"URL路径规范化: {original_path} -> {normalized_path}")
                data['path'] = normalized_path
            
            # 规范化查询参数
            if 'query_params' in data:
                data['query_params'] = self._normalize_params(data['query_params'])
            
        except Exception as e:
            self.notes.append(f"URL规范化错误: {str(e)}")
        
        return data
    
    def _decode_unicode_escapes(self, text: str) -> str:
        """
        解码%uXXXX格式的Unicode转义
        
        Args:
            text: 包含Unicode转义的字符串
            
        Returns:
            str: 解码后的字符串
        """
        # %uXXXX格式
        pattern = r'%u([0-9a-fA-F]{4})'
        
        def replace(match):
            hex_value = match.group(1)
            try:
                return chr(int(hex_value, 16))
            except ValueError:
                return match.group(0)
        
        return re.sub(pattern, replace, text)
    
    def _normalize_path(self, path: str) -> str:
        """
        规范化文件路径
        
        移除./ ../等相对路径引用
        
        Args:
            path: 原始路径
            
        Returns:
            str: 规范化后的路径
        """
        if not path:
            return path
        
        # 分割路径
        parts = path.split("/")
        normalized_parts = []
        
        for part in parts:
            if part == "..":
                if normalized_parts:
                    normalized_parts.pop()
            elif part != ".":
                normalized_parts.append(part)
        
        # 保持前导斜杠
        if path.startswith("/"):
            normalized_parts.insert(0, "")
        
        return "/".join(normalized_parts)
    
    def _normalize_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        规范化参数字典
        
        Args:
            params: 原始参数字典
            
        Returns:
            Dict[str, Any]: 规范化后的参数字典
        """
        normalized = {}
        for key, value in params.items():
            # 解码URL编码
            if isinstance(value, str):
                decoded_key = urllib_parse_unquote(key)
                decoded_value = urllib_parse_unquote(value)
                normalized[decoded_key] = decoded_value
            else:
                normalized[key] = value
        return normalized
    
    def _normalize_case(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        规范化大小写
        
        对于HTTP头和某些参数进行标准化
        """
        # HTTP头统一使用小写（已由解析器处理）
        if 'headers' in data:
            # 保留原始大小写但也添加小写版本
            lowercase_headers = {k.lower(): v for k, v in data['headers'].items()}
            # 合并，保持原有键
            data['headers'] = {**lowercase_headers, **data['headers']}
        
        return data
    
    def _normalize_whitespace(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        规范化空白字符
        
        处理：
        - 多余的空格和制表符
        - 特殊空白字符
        """
        # 规范化body中的空白
        if 'body' in data and isinstance(data['body'], str):
            body = data['body']
            # 规范化空白字符
            body = re.sub(r'\s+', ' ', body)
            body = body.strip()
            data['body'] = body
            if body != data['body']:
                self.notes.append("空白字符规范化: 移除多余空白")
        
        # 规范化header值
        if 'headers' in data:
            for key in data['headers']:
                value = data['headers'][key]
                if isinstance(value, str):
                    # 移除控制字符
                    cleaned = re.sub(r'\s+', ' ', value).strip()
                    if cleaned != value:
                        data['headers'][key] = cleaned
        
        return data
    
    def _normalize_special_chars(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        规范化特殊字符
        
        移除或替换潜在的危险字符
        """
        # 规范化path中的控制字符
        if 'path' in data:
            path = data['path']
            cleaned = self.CONTROL_CHARS.sub('', path)
            if cleaned != path:
                self.notes.append("特殊字符规范化: 移除控制字符")
                data['path'] = cleaned
        
        # 规范化query_params
        if 'query_params' in data:
            normalized_params = {}
            for key, value in data['query_params'].items():
                if isinstance(value, str):
                    # 移除控制字符
                    cleaned = self.CONTROL_CHARS.sub('', value)
                    normalized_params[key] = cleaned
                else:
                    normalized_params[key] = value
            data['query_params'] = normalized_params
        
        return data
    
    def normalize_string(self, text: str, remove_control: bool = True) -> str:
        """
        规范化单个字符串
        
        Args:
            text: 原始字符串
            remove_control: 是否移除控制字符
            
        Returns:
            str: 规范化后的字符串
        """
        if not isinstance(text, str):
            return str(text)
        
        # URL解码
        text = urllib_parse_unquote(text)
        text = urllib_parse_unquote(text)
        
        # 移除控制字符
        if remove_control:
            text = self.CONTROL_CHARS.sub('', text)
        
        # 规范化空白
        text = re.sub(r'\s+', ' ', text).strip()
        
        return text
    
    def detect_threats(self, request_info) -> Dict[str, List[str]]:
        """
        检测潜在威胁
        
        Args:
            request_info: RequestInfo对象或字典
            
        Returns:
            Dict[str, List[str]]: 检测到的威胁列表
        """
        threats = {
            "sql_injection": [],
            "xss": [],
            "path_traversal": [],
            "other": []
        }
        
        # 确保是字典格式
        if hasattr(request_info, 'to_dict'):
            data = request_info.to_dict()
        elif isinstance(request_info, dict):
            data = request_info.copy()
        else:
            return threats
        
        # 检查path
        path = data.get('path', '')
        
        # SQL注入检测
        if self.SQLI_PATTERN.search(path):
            threats["sql_injection"].append(f"Path中检测到SQL注入特征: {path}")
        
        # XSS检测
        if self.XSS_PATTERN.search(path):
            threats["xss"].append(f"Path中检测到XSS特征: {path}")
        
        # 路径遍历检测
        if ".." in path or path.startswith("/etc/") or path.startswith("/proc/"):
            threats["path_traversal"].append(f"潜在路径遍历: {path}")
        
        # 检查query_params
        for key, value in data.get('query_params', {}).items():
            if isinstance(value, str):
                if self.SQLI_PATTERN.search(value):
                    threats["sql_injection"].append(f"参数'{key}'中检测到SQL注入")
                if self.XSS_PATTERN.search(value):
                    threats["xss"].append(f"参数'{key}'中检测到XSS")
        
        # 检查body
        body = data.get('body', '')
        if isinstance(body, str):
            if self.SQLI_PATTERN.search(body):
                threats["sql_injection"].append("Body中检测到SQL注入")
            if self.XSS_PATTERN.search(body):
                threats["xss"].append("Body中检测到XSS")
        
        return threats


def urllib_parse_unquote(text: str) -> str:
    """
    URL解码的便捷封装
    
    Args:
        text: URL编码字符串
        
    Returns:
        str: 解码后的字符串
    """
    import urllib.parse
    try:
        return urllib.parse.unquote(text)
    except Exception:
        return text


def normalize_request(request_info) -> Tuple[Dict[str, Any], List[str]]:
    """
    便捷的请求规范化函数
    
    Args:
        request_info: RequestInfo对象或字典
        
    Returns:
        Tuple[Dict[str, Any], List[str]]: (规范化后的数据, 规范化说明列表)
    """
    normalizer = RequestNormalizer()
    return normalizer.normalize(request_info)
