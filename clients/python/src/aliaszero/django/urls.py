from django.urls import path

from . import views

app_name = "aliaszero"
urlpatterns = [path("contact", views.contact, name="contact")]
