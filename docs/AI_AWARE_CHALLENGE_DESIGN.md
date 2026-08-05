# AI-aware CTF challenge design

## Objective

The goal is not to ban AI or detect its use.

The goal is to ensure the participant must still demonstrate the intended cyber technique.

> **AI permitted; skill demonstration required.**

## Preferred patterns

### Per-team state

Generate a different target, artefact, nonce, credential, payload, packet capture or answer derivation for each team or session.

This prevents a universal answer from replacing the exercise.

### Intermediate observations

Require one or more values that can only be obtained by inspecting or interacting with the participant's instance.

Examples:

- packet field value;
- memory offset;
- service banner fragment;
- decoded protocol identifier;
- register address;
- RF centre frequency;
- modulation observation;
- filesystem metadata;
- process identifier;
- response header;
- challenge-generated evidence token.

### Dynamic services

Prefer live state over static text when it supports the learning objective.

AI can still assist with:

- explaining a protocol;
- generating analysis code;
- identifying tool options;
- debugging syntax.

But the participant must apply that assistance to the real target.

### Staged challenges

Split complex exercises into checkpoints that reflect the technique:

1. identify;
2. inspect;
3. analyse;
4. exploit or recover;
5. explain or validate.

This improves both learning and telemetry.

### Post-solve reinforcement

After a solve, consider providing:

- intended technique summary;
- alternative approaches;
- key defensive lesson;
- optional reflection question;
- relevant references.

## Avoid

- obscure trivia purely to defeat language models;
- arbitrary spelling or formatting traps;
- pretending AI-use detection is reliable;
- banning useful research tools without a learning reason;
- universal static flags where per-team derivation is practical.
