"""
规则管理器

提供基础的规则存储和匹配机制。

功能：
- 规则存储（内存dict或JSON文件）
- 规则格式定义
- 基础的allow/block/log处理逻辑
- 响应处理
"""

import json
import re
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Callable
from enum import Enum

from ..core.normalizer import NormalizedRequestInfo

logger = logging.getLogger(__name__)


class ActionType(Enum):
    """
    规则动作类型
    
    Attributes:
        ALLOW: 允许请求
        BLOCK: 阻止请求
        LOG: 记录日志
        CUSTOM: 自定义处理
    """
    ALLOW = 'allow'
    BLOCK = 'block'
    LOG = 'log'
    CUSTOM = 'custom'


@dataclass
class Rule:
    """
    规则定义
    
    Attributes:
        name: 规则名称
        description: 规则描述
        pattern: 匹配模式（正则表达式）
        action: 动作类型
        enabled: 是否启用
        priority: 优先级
        metadata: 附加元数据
    """
    name: str
    description: str = ''
    pattern: str = ''
    action: ActionType = ActionType.LOG
    enabled: bool = True
    priority: int = 100
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """初始化后处理"""
        if isinstance(self.action, str):
            self.action = ActionType(self.action)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'name': self.name,
            'description': self.description,
            'pattern': self.pattern,
            'action': self.action.value,
            'enabled': self.enabled,
            'priority': self.priority,
            'metadata': self.metadata,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Rule':
        """从字典创建规则"""
        return cls(
            name=data.get('name', ''),
            description=data.get('description', ''),
            pattern=data.get('pattern', ''),
            action=ActionType(data.get('action', 'log')),
            enabled=data.get('enabled', True),
            priority=data.get('priority', 100),
            metadata=data.get('metadata', {}),
        )


@dataclass
class CheckResult:
    """
    规则检查结果
    
    Attributes:
        blocked: 是否被阻止
        rule_name: 匹配的规则名称
        action: 执行的的动作
        message: 响应消息
        details: 详细信息
    """
    blocked: bool = False
    rule_name: str = ''
    action: ActionType = ActionType.LOG
    message: str = ''
    details: Dict[str, Any] = field(default_factory=dict)
    
    @classmethod
    def allowed(cls) -> 'CheckResult':
        """创建允许结果"""
        return cls(blocked=False)
    
    @classmethod
    def blocked(cls, rule_name: str, message: str = '') -> 'CheckResult':
        """创建阻止结果"""
        return cls(
            blocked=True,
            rule_name=rule_name,
            action=ActionType.BLOCK,
            message=message,
        )


class RulesManager:
    """
    规则管理器
    
    提供规则的添加、删除、匹配和执行功能。
    
    Example:
        manager = RulesManager()
        manager.add_rule(Rule(name='block-xss', pattern='<script', action='block'))
        result = manager.check(request_info)
    """
    
    def __init__(self, storage_type: str = 'memory'):
        """
        初始化规则管理器
        
        Args:
            storage_type: 存储类型 ('memory' 或 'file')
        """
        self.rules: Dict[str, Rule] = {}
        self.storage_type = storage_type
        self.custom_handlers: Dict[str, Callable] = {}
        
        # 预置默认规则
        self._init_default_rules()
    
    def _init_default_rules(self) -> None:
        """初始化默认规则"""
        default_rules = [
            Rule(
                name='block-path-traversal',
                description='阻止路径遍历攻击',
                pattern=r'\.\./',
                action=ActionType.BLOCK,
                priority=10,
            ),
            Rule(
                name='block-sql-keyword',
                description='阻止SQL注入关键字',
                pattern=r'(union|select|insert|update|delete|drop|create)\s+',
                action=ActionType.BLOCK,
                priority=20,
            ),
            Rule(
                name='block-xss-script',
                description='阻止XSS脚本标签',
                pattern=r'<script|javascript:|vbscript:',
                action=ActionType.BLOCK,
                priority=20,
            ),
            Rule(
                name='block-null-bytes',
                description='阻止空字节注入',
                pattern=r'%00|\x00',
                action=ActionType.BLOCK,
                priority=30,
            ),
            Rule(
                name='log-all',
                description='记录所有请求',
                pattern='.*',
                action=ActionType.LOG,
                priority=1000,
            ),
        ]
        
        for rule in default_rules:
            self.add_rule(rule)
    
    def add_rule(self, rule: Rule) -> bool:
        """
        添加规则
        
        Args:
            rule: 规则对象
            
        Returns:
            是否成功添加
        """
        if not rule.name:
            logger.error("Cannot add rule without name")
            return False
        
        # 编译正则表达式（如果提供了模式）
        if rule.pattern and rule.pattern != '.*':
            try:
                re.compile(rule.pattern)
            except re.error as e:
                logger.error(f"Invalid regex pattern in rule {rule.name}: {e}")
                return False
        
        self.rules[rule.name] = rule
        logger.info(f"Rule added: {rule.name}")
        return True
    
    def remove_rule(self, name: str) -> bool:
        """
        删除规则
        
        Args:
            name: 规则名称
            
        Returns:
            是否成功删除
        """
        if name in self.rules:
            del self.rules[name]
            logger.info(f"Rule removed: {name}")
            return True
        return False
    
    def get_rule(self, name: str) -> Optional[Rule]:
        """
        获取规则
        
        Args:
            name: 规则名称
            
        Returns:
            规则对象，如果不存在则返回None
        """
        return self.rules.get(name)
    
    def list_rules(self, enabled_only: bool = False) -> List[Rule]:
        """
        列出所有规则
        
        Args:
            enabled_only: 只返回启用的规则
            
        Returns:
            规则列表
        """
        rules = list(self.rules.values())
        if enabled_only:
            rules = [r for r in rules if r.enabled]
        return sorted(rules, key=lambda r: r.priority)
    
    def enable_rule(self, name: str, enabled: bool = True) -> bool:
        """
        启用/禁用规则
        
        Args:
            name: 规则名称
            enabled: 是否启用
            
        Returns:
            是否成功
        """
        if name in self.rules:
            self.rules[name].enabled = enabled
            logger.info(f"Rule {name} {'enabled' if enabled else 'disabled'}")
            return True
        return False
    
    def load_from_file(self, filepath: str) -> int:
        """
        从JSON文件加载规则
        
        Args:
            filepath: 文件路径
            
        Returns:
            加载的规则数量
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
                rules_data = data.get('rules', [])
                count = 0
                for rule_data in rules_data:
                    rule = Rule.from_dict(rule_data)
                    if self.add_rule(rule):
                        count += 1
                logger.info(f"Loaded {count} rules from {filepath}")
                return count
        except Exception as e:
            logger.error(f"Failed to load rules from {filepath}: {e}")
            return 0
    
    def save_to_file(self, filepath: str) -> bool:
        """
        保存规则到JSON文件
        
        Args:
            filepath: 文件路径
            
        Returns:
            是否成功
        """
        try:
            data = {
                'rules': [rule.to_dict() for rule in self.rules.values()]
            }
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            logger.info(f"Saved {len(self.rules)} rules to {filepath}")
            return True
        except Exception as e:
            logger.error(f"Failed to save rules to {filepath}: {e}")
            return False
    
    def register_custom_handler(self, action: str, handler: Callable) -> bool:
        """
        注册自定义处理函数
        
        Args:
            action: 动作名称
            handler: 处理函数
            
        Returns:
            是否成功
        """
        self.custom_handlers[action] = handler
        logger.info(f"Custom handler registered for action: {action}")
        return True
    
    def check(self, request_info: NormalizedRequestInfo) -> CheckResult:
        """
        检查请求是否匹配规则
        
        Args:
            request_info: 规范化后的请求信息
            
        Returns:
            检查结果
        """
        # 获取所有启用的规则（按优先级排序）
        enabled_rules = [r for r in self.list_rules(enabled_only=True)]
        
        for rule in enabled_rules:
            if rule.action == ActionType.ALLOW:
                # ALLOW规则单独处理
                continue
            
            if self._match_rule(rule, request_info):
                # 执行规则动作
                return self._execute_action(rule, request_info)
        
        # 没有匹配到BLOCK规则，允许请求
        return CheckResult.allowed()
    
    def _match_rule(self, rule: Rule, request_info: NormalizedRequestInfo) -> bool:
        """
        检查请求是否匹配规则
        
        Args:
            rule: 规则对象
            request_info: 请求信息
            
        Returns:
            是否匹配
        """
        if not rule.pattern:
            return False
        
        # 如果模式是.*，表示匹配所有
        if rule.pattern == '.*':
            return True
        
        # 构建要匹配的文本
        match_text = self._build_match_text(request_info)
        
        try:
            if re.search(rule.pattern, match_text, re.IGNORECASE):
                logger.debug(f"Request matched rule: {rule.name}")
                return True
        except re.error as e:
            logger.error(f"Regex error in rule {rule.name}: {e}")
        
        return False
    
    def _build_match_text(self, request_info: NormalizedRequestInfo) -> str:
        """
        构建要匹配的文本
        
        Args:
            request_info: 请求信息
            
        Returns:
            合并的匹配文本
        """
        parts = []
        
        # 添加路径
        if request_info.path:
            parts.append(request_info.path)
        
        # 添加查询参数
        if request_info.query_params:
            query_str = '&'.join(
                f"{k}={v}" if not isinstance(v, list) else '&'.join(f"{k}={vv}" for vv in v)
                for k, v in request_info.query_params.items()
            )
            parts.append(query_str)
        
        # 添加请求体（如果是字符串）
        if request_info.body:
            if isinstance(request_info.body, str):
                parts.append(request_info.body)
            elif isinstance(request_info.body, dict):
                parts.append(str(request_info.body))
        
        return ' '.join(parts)
    
    def _execute_action(self, rule: Rule, request_info: NormalizedRequestInfo) -> CheckResult:
        """
        执行规则动作
        
        Args:
            rule: 规则对象
            request_info: 请求信息
            
        Returns:
            检查结果
        """
        if rule.action == ActionType.BLOCK:
            message = f"Request blocked by rule: {rule.name}"
            if rule.description:
                message += f" ({rule.description})"
            logger.warning(f"Blocked request: {request_info.path} by rule {rule.name}")
            return CheckResult.blocked(rule.name, message)
        
        elif rule.action == ActionType.ALLOW:
            logger.debug(f"Request allowed by rule: {rule.name}")
            return CheckResult.allowed()
        
        elif rule.action == ActionType.CUSTOM:
            handler = self.custom_handlers.get(rule.name)
            if handler:
                return handler(request_info)
            return CheckResult.allowed()
        
        elif rule.action == ActionType.LOG:
            logger.info(f"Request logged by rule: {rule.name}")
            return CheckResult.allowed()
        
        return CheckResult.allowed()
