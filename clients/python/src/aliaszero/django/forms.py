"""A Django form for a contact page that sends through AliasZero."""

from __future__ import annotations

from django import forms

from aliaszero import AliasZeroRejected, AliasZeroValidationError, Contact
from aliaszero.contact import LIMITS
from aliaszero.handler import REFUSED

from . import get_client


class ContactForm(forms.Form):
    name = forms.CharField(max_length=LIMITS["name"])
    email = forms.EmailField(max_length=LIMITS["email"])
    subject = forms.CharField(max_length=LIMITS["subject"], required=False)
    message = forms.CharField(widget=forms.Textarea, max_length=LIMITS["message"])
    # Honeypot. Hide it with CSS; people leave it empty and bots fill it.
    website = forms.CharField(required=False, label="Leave this empty", widget=forms.TextInput(attrs={"autocomplete": "off", "tabindex": "-1"}))

    def send(self) -> str:
        """Send a valid form. Returns the relay status, or "ignored" for a filled honeypot.

        Raises aliaszero errors for problems past the form; a rejection is
        also added to the form as a non-field error.
        """
        c = Contact.from_mapping(self.cleaned_data)
        try:
            return get_client().submit_contact(c)["status"]
        except AliasZeroValidationError as e:
            for f, msg in e.errors.items():
                self.add_error(f if f in self.fields else None, msg)
            raise
        except AliasZeroRejected:
            # The reason stays on the raised error for your own code and log.
            self.add_error(None, REFUSED)
            raise
