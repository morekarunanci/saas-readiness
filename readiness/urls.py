from django.urls import path

from readiness import views

urlpatterns = [
    path("", views.home, name="home"),
]