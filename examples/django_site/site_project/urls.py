from django.urls import include, path

from contact import views

urlpatterns = [
    path("", views.contact_page, name="contact"),
    # JSON endpoint with the same shape as the Node example, so the React form can post here.
    path("api/", include("aliaszero.django.urls")),
]
