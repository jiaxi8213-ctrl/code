"""
日志工具模块
提供统一的日志记录功能
"""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from config import config


class WAFLogger:
    """
    WAF专用日志器
    
    提供格式化日志输出，支持控制台和文件输出
    """
    
    _instance: Optional['WAFLogger'] = None
    _initialized: bool = False
    
    def __new__(cls):
        """单例模式"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        """初始化日志器"""
        if not WAFLogger._initialized:
            self.logger = self._setup_logger()
            WAFLogger._initialized = True
    
    def _setup_logger(self) -> logging.Logger:
        """
        设置日志器
        
        Returns:
            配置好的logging.Logger实例
        """
        logger = logging.getLogger("LightWAF")
        
        # 设置日志级别
        log_level = getattr(logging, config.LOG_LEVEL.upper(), logging.INFO)
        logger.setLevel(log_level)
        
        # 避免重复添加handler
        if logger.handlers:
            return logger
        
        # 创建格式器
        formatter = logging.Formatter(config.LOG_FORMAT)
        
        # 控制台处理器
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(log_level)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
        # 文件处理器
        try:
            log_dir = config.LOG_DIR
            log_dir.mkdir(parents=True, exist_ok=True)
            
            # 按日期生成日志文件名
            date_str = datetime.now().strftime("%Y%m%d")
            log_file = config.LOG_DIR / f"waf_{date_str}.log"
            
            file_handler = logging.FileHandler(log_file, encoding='utf-8')
            file_handler.setLevel(log_level)
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except (OSError, IOError) as e:
            # 如果无法创建日志文件，只使用控制台
            pass
        
        return logger
    
    def debug(self, message: str, **kwargs):
        """记录调试日志"""
        self.logger.debug(self._format_message(message, **kwargs))
    
    def info(self, message: str, **kwargs):
        """记录信息日志"""
        self.logger.info(self._format_message(message, **kwargs))
    
    def warning(self, message: str, **kwargs):
        """记录警告日志"""
        self.logger.warning(self._format_message(message, **kwargs))
    
    def error(self, message: str, **kwargs):
        """记录错误日志"""
        self.logger.error(self._format_message(message, **kwargs))
    
    def critical(self, message: str, **kwargs):
        """记录严重错误日志"""
        self.logger.critical(self._format_message(message, **kwargs))
    
    def exception(self, message: str, **kwargs):
        """记录异常日志（包含堆栈跟踪）"""
        self.logger.exception(self._format_message(message, **kwargs))
    
    def _format_message(self, message: str, **kwargs) -> str:
        """
        格式化日志消息
        
        Args:
            message: 基础消息
            **kwargs: 额外上下文信息
            
        Returns:
            格式化后的消息
        """
        if kwargs:
            context = " | ".join(f"{k}={v}" for k, v in kwargs.items())
            return f"{message} | Context: {context}"
        return message
    
    def log_request(self, request_info: dict, action: str, blocked: bool = False):
        """
        记录请求日志
        
        Args:
            request_info: 请求信息字典
            action: 采取的动作
            blocked: 是否被阻止
        """
        log_data = {
            "ip": request_info.get("client_ip", "unknown"),
            "method": request_info.get("method", "UNKNOWN"),
            "path": request_info.get("path", "/"),
            "action": action,
            "blocked": blocked,
        }
        
        if blocked:
            self.warning(f"Request blocked", **log_data)
        else:
            self.info(f"Request processed", **log_data)


# 创建全局日志实例
waf_logger = WAFLogger()
