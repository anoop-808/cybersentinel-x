# Friend onboarding worksheet

Complete this while reading the project. Do not just tick boxes; write the explanation in your own words.

## Run the system
- [ ] I can create the Python virtual environment.
- [ ] I can install backend dependencies.
- [ ] I can start FastAPI and open `/docs`.
- [ ] I can install frontend dependencies and start Vite.
- [ ] I can open the dashboard and explain where the data comes from.

## Trace one event
- [ ] I can identify its source channel/provider and Event ID.
- [ ] I can distinguish source Event ID from database primary key.
- [ ] I can find the normalized event and raw payload.
- [ ] I can explain which detector processed it.
- [ ] I can find the rule/ML/fused output.
- [ ] I can explain the final risk without calling it a calibrated probability.

## Trace one incident
- [ ] I can identify the events included in the incident.
- [ ] I can explain why each event was correlated.
- [ ] I can inspect the timeline ordering.
- [ ] I can identify ATT&CK mappings and the evidence supporting each.
- [ ] I can generate or inspect the investigation report.

## Make one safe change
- [ ] I can add a rule with a positive fixture.
- [ ] I can add a negative/benign fixture.
- [ ] I can run backend tests.
- [ ] I can run the frontend production build.
- [ ] I can review the Git diff and make a commit on a feature branch.

## Questions I should be able to answer
1. Why do we export events to JSON instead of making the first version a live Windows service?
2. What does normalization do?
3. What is the difference between a rule score, ML output and final risk?
4. Why is a PowerShell process not automatically malicious?
5. Why can PID-only event correlation be wrong?
6. What evidence is required before assigning an ATT&CK technique?
7. How do we prevent dataset leakage?
8. What does a confusion matrix tell us?
9. Which parts of the current demo use synthetic data?
10. What is the next milestone and its acceptance criteria?
