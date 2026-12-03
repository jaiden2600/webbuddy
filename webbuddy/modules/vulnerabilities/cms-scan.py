from webbuddy.sdk import Module, nuclei

# CMS name -> nuclei tag; else first word
TAG_ALIASES = {
    "wordpress":  "wordpress",
    "joomla":     "joomla",
    "drupal":     "drupal",
    "magento":    "magento",
    "prestashop": "prestashop",
    "typo3":      "typo3",
    "moodle":     "moodle",
    "ghost":      "ghost",
    "concrete5":  "concrete5",
}


@Module(batch=True, dependencies=["cms-detect"], tools=["nuclei"],
        description="Runs nuclei's per-CMS templates against hosts a CMS was detected on (WordPress/Joomla/Drupal/...)")
def CmsScan(targets, context):
    # cms asset values are "<CMS name>\t<url>"; group hosts by nuclei tag
    ByTag: dict = {}
    for Value in context.Assets(kind="cms"):
        Name, Separator, Url = Value.partition("\t")
        if not Url:
            continue
        Key = Name.strip().lower()
        Tag = TAG_ALIASES.get(Key) or (Key.split()[0] if Key else "")
        if Tag:
            ByTag.setdefault(Tag, set()).add(Url)

    Findings = []
    for Tag, Hosts in ByTag.items():
        Findings += nuclei.Run(context, sorted(Hosts), f"cms-scan-{Tag}", tags=Tag)
    return Findings
