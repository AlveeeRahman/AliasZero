// Copyright (c) Meta Platforms, Inc. and affiliates.
// Scaffolded from the Astryx "contact-form" page template
// (npx astryx template contact-form) and changed to post to AliasZero
// through the site's own backend.

import { useState } from "react";
import { VStack } from "@astryxdesign/core/Layout";
import { Center } from "@astryxdesign/core/Center";
import { Section } from "@astryxdesign/core/Section";
import { Grid } from "@astryxdesign/core/Grid";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { Divider } from "@astryxdesign/core/Divider";
import { Banner } from "@astryxdesign/core/Banner";
import { useAnnounce } from "@astryxdesign/core/hooks";
import { useAliasZeroContact } from "../useAliasZeroContact";

type Status = { type: "error"; message: string } | undefined;
const err = (message?: string): Status => (message ? { type: "error", message } : undefined);

export default function ContactFormPage({ endpoint = "/api/contact", fetcher }: { endpoint?: string; fetcher?: typeof fetch }) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [subject, setSubject] = useState("");
  const [message, setMessage] = useState("");
  const { state, errors, error, submit, reset, isSending } = useAliasZeroContact(endpoint, { fetch: fetcher });
  // The banners appear after a click, so screen readers would not read them
  // on their own (WCAG 4.1.3 Status Messages). Astryx's live region says them.
  // Field errors need nothing here: Astryx already puts them in a live region.
  const announce = useAnnounce();

  const send = async () => {
    const r = await submit({ name, email, subject, message });
    if (r.ok) {
      setSubject("");
      setMessage("");
      announce("Thanks, your message is on its way. We reply to the email address you gave.");
    } else if (r.error) {
      announce(`Your message was not sent. ${r.error}`, "assertive");
    }
  };

  return (
    <Center role="main" axis="horizontal">
      <VStack hAlign="center" width="100%">
        <Section width="100%" maxWidth={800} padding={6} paddingBlock={10} variant="section">
          <VStack gap={6}>
            <VStack gap={2} hAlign="center">
              <Text as="h1" type="display-1" weight="bold">
                Contact support
              </Text>
              <Text type="body" color="secondary">
                Write to us and we answer by email, in the same thread.
              </Text>
            </VStack>

            {state === "sent" && (
              <Banner
                status="success"
                title="Thanks, your message is on its way."
                description="We reply to the email address you gave."
                isDismissable
                onDismiss={reset}
              />
            )}
            {state === "error" && error && <Banner status="error" title="Your message was not sent." description={error} />}

            <VStack gap={5}>
              <Grid columns={{ minWidth: 260 }} gap={4}>
                <TextInput
                  label="Name"
                  placeholder="Your name"
                  autoComplete="name"
                  isRequired
                  value={name}
                  onChange={setName}
                  status={err(errors.name)}
                />
                <TextInput
                  label="Email"
                  type="email"
                  placeholder="you@example.com"
                  autoComplete="email"
                  isRequired
                  value={email}
                  onChange={setEmail}
                  status={err(errors.email)}
                />
              </Grid>
              <TextInput label="Subject" placeholder="What is it about?" isOptional value={subject} onChange={setSubject} status={err(errors.subject)} />
            </VStack>

            <Divider />

            <TextArea
              label="Message"
              placeholder="How can we help?"
              rows={6}
              maxLength={20000}
              isRequired
              value={message}
              onChange={setMessage}
              status={err(errors.message)}
            />

            <Button label={isSending ? "Sending" : "Send message"} variant="primary" size="lg" isLoading={isSending} onClick={send} />
          </VStack>
        </Section>
      </VStack>
    </Center>
  );
}
