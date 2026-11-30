from django.shortcuts import render

from aliaszero import AliasZeroError
from aliaszero.django.forms import ContactForm


def contact_page(request):
    sent = None
    if request.method == "POST":
        form = ContactForm(request.POST)
        if form.is_valid():
            try:
                sent = form.send()
            except AliasZeroError:
                form.add_error(None, "Your message could not be sent right now. Please try again later.")
            else:
                if sent in ("forwarded", "ignored"):
                    form = ContactForm()
    else:
        form = ContactForm()
    return render(request, "contact/page.html", {"form": form, "sent": sent})
