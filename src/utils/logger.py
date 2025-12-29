"""
日志工具模块

提供WAF专用的日志记录功能。

功能：
- 彩色日志输出（控制台）
- 文件日志
- 独立的请求日志
- 格式化输出
"""

import os
import sys
import logging
import datetime
from typing import Optional
from pathlib import Path


class ColoredFormatter(logging.Formatter):
    """
    彩色日志格式化器
    
    在终端支持颜色时输出彩色日志。
    """
    
    # 颜色代码
    COLORS = {
        'DEBUG': '\033[36m',    # 青色
        'INFO': '\033[32m',     # 绿色
        'WARNING': '\033[33m',  # 黄色
        'ERROR': '\033[31m',    # 红色
        'CRITICAL': '\033[35m', # 紫色
    }
    RESET = '\033[0m'
    
    def format(self, record: logging.LogRecord) -> str:
        """格式化日志记录"""
        # 添加颜色
        levelname = record.levelname
        msg = super().format(record)
        
        # 检查终端是否支持颜色
        if sys.stdout.isatty():
            color = self.COLORS.get(levelname, '')
            return f"{color}{msg}{self.RESET}"
        return msg


class WafLogger:
    """
    WAF专用日志器
    
    提供请求日志和安全日志的分离记录。
    
    Example:
        logger = WafLogger.get_logger(__name__)
        logger.info("Request logged")
    """
    
    _instance = None
    _loggers: dict = {}
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        self.log_dir = '/home/engine/project/logs'
        self._ensure_log_dir()
        
        # 配置根日志器
        self._setup_root_logger()
        self._initialized = True
    
    def _ensure_log_dir(self) -> None:
        """确保日志目录存在"""
        Path(self.log_dir).mkdir(parents=True, exist_ok=True)
    
    def _setup_root_logger(self) -> None:
        """配置根日志器"""
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.DEBUG)
        
        # 清除现有处理器
        root_logger.handlers.clear()
        
        # 控制台处理器
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(ColoredFormatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        ))
        root_logger.addHandler(console_handler)
        
        # 通用日志文件
        self._setup_file_handler('waf.log', logging.INFO)
        
        # 请求日志文件
        self._setup_file_handler('requests.log', logging.DEBUG, 'waf.requests')
        
        # 安全日志文件
        self._setup_file_handler('security.log', logging.WARNING, 'waf.security')
    
    def _setup_file_handler(self, filename: str, level: int, logger_name: Optional[str] = None) -> None:
        """
        设置文件处理器
        
        Args:
            filename: 日志文件名
            level: 日志级别
            logger_name: 日志器名称
        """
        log_path = os.path.join(self.log_dir, filename)
        
        file_handler = logging.FileHandler(log_path, encoding='utf-8')
        file_handler.setLevel(level)
        
        formatter = logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(formatter)
        
        if logger_name:
            logger = logging.getLogger(logger_name)
            logger.addHandler(file_handler)
        else:
            logging.getLogger().addHandler(file_handler)
    
    @classmethod
    def get_logger(cls, name: str) -> logging.Logger:
        """
        获取日志器
        
        Args:
            name: 日志器名称（通常使用__name__）
            
        Returns:
            配置好的日志器
        """
        if name not in cls._loggers:
            cls._loggers[name] = logging.getLogger(name)
        return cls._loggers[name]
    
    @classmethod
    def log_request(cls, method: str, path: str, ip: str, status_code: int = 200, 
                    duration: float = 0.0, blocked: bool = False) -> None:
        """
        记录请求日志
        
        Args:
            method: HTTP方法
            path: 请求路径
            ip: 客户端IP
            status_code: 响应状态码
            duration: 请求耗时（秒）
            blocked: 是否被阻止
        """
        logger = cls.get_logger('waf.requests')
        
        log_entry = {
            'timestamp': datetime.datetime.now().isoformat(),
            'method': method,
            'path': path,
            'ip': ip,
            'status_code': status_code,
            'duration': f'{duration:.4f}s',
            'blocked': blocked,
        }
        
        if blocked:
            logger.warning(f"BLOCKED: {log_entry}")
        else:
            logger.info(f"REQUEST: {log_entry}")
    
    @classmethod
    def log_security_event(cls, event_type: str, details: dict) -> None:
        """
        记录安全事件
        
        Args:
            event_type: 事件类型
            details: 详细信息
        """
        logger = cls.get_logger('waf.security')
        
        log_entry = {
            'timestamp': datetime.datetime.now().isoformat(),
            'event_type': event_type,
            **details
        }
        
        logger.warning(f"SECURITY: {log_entry}")


def setup_logger(name: str = 'waf', log_level: int = logging.INFO) -> logging.Logger:
    """
    快速设置日志器
    
    Args:
        name: 日志器名称
        log_level: 日志级别
        
    Returns:
        配置好的日志器
    """
    logger = logging.getLogger(name)
    logger.setLevel(log_level)
    
    # 避免重复添加处理器
    if not logger.handlers:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(log_level)
        
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
    
    return logger
