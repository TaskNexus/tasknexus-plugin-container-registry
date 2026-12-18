from __future__ import annotations

from ..exceptions import RegistryPluginError
from ..models import RegistryInstance
from .aliyun_enterprise import AliyunEnterpriseAdapter
from .aliyun_personal import AliyunPersonalAdapter
from .base import RegistryAdapter
from .oci_v2 import OciV2Adapter


def build_registry_adapter(instance: RegistryInstance) -> RegistryAdapter:
    if instance.provider == RegistryInstance.Providers.ALIYUN_PERSONAL:
        return AliyunPersonalAdapter(instance)
    if instance.provider == RegistryInstance.Providers.ALIYUN_ENTERPRISE:
        return AliyunEnterpriseAdapter(instance)
    if instance.provider == RegistryInstance.Providers.OCI_V2:
        return OciV2Adapter(instance)
    raise RegistryPluginError(f"不支持的容器镜像源类型：{instance.provider}", 400)
