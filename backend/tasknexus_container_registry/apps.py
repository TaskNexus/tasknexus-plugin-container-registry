from django.apps import AppConfig


class ContainerRegistryConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tasknexus_container_registry"
    label = "container_registry"
    verbose_name = "Container Registry"
