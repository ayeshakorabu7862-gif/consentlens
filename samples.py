SAMPLES = [
 dict(name="Ad partners may receive data", purpose="to provide the service", text="We collect your name and email to provide the service. We may share your data with advertising partners.", expect=dict(sharing="permitted")),
 dict(name="No sharing promise", purpose="to provide the service", text="We do not share personal information with third parties. We never sell user data. We collect your email to send receipts.", expect=dict(sharing="prohibited")),
 dict(name="Storage without a period", purpose="account", text="We collect your email address to create your account. We store your information on our servers.", expect=dict(retention="unclear")),
 dict(name="Clear retention", purpose="account", text="We collect your email to send receipts. Information is deleted after 30 days.", expect=dict(retention="clear")),
 dict(name="Withdrawal available", purpose="newsletter", text="We use your email to send updates. You may withdraw your consent at any time by emailing privacy@example.test.", expect=dict(withdrawal="available")),
 dict(name="Withdrawal not mentioned", purpose="newsletter", text="We collect your email to send receipts.", expect=dict(withdrawal="unknown")),
 dict(name="Bundled consent", purpose="app", text="By using this app you agree to all of the following purposes including marketing and sharing.", expect=dict(granularity="bundled")),
 dict(name="Separate optional consent", purpose="app", text="Marketing emails are optional and you can opt in separately. We collect your name to provide the service.", expect=dict(granularity="separate")),
 dict(name="Hotel rating job asks too much", purpose="hotel rating task", text="To complete the rating task we need your name, your contact list and your net banking password. You must accept immediately. A registration fee is required before the first task. Consent cannot be withdrawn.", expect=dict(gap="critical", withdrawal="blocked", pressure="pressure")),
 dict(name="Contradictory statements", purpose="to provide the service", text="We do not share personal information. We may share your data with partners.", expect=dict(sharing="contradictory")),
]
