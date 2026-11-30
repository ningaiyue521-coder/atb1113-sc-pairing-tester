param([Parameter(Mandatory=$true)][string]$TraceFile,
      [Parameter(Mandatory=$true)][string]$OutputFile)
$ErrorActionPreference = 'Stop'
$items = [System.Collections.Generic.List[object]]::new()
Get-WinEvent -Path $TraceFile -Oldest -ErrorAction Stop | ForEach-Object {
    if ($_.ProviderName -eq 'Microsoft-Windows-BTH-BTHPORT' -and $_.Id -eq 402) {
        [xml]$document = $_.ToXml()
        $fields = @{}
        foreach ($entry in $document.Event.EventData.Data) {
            $fields[[string]$entry.Name] = [string]$entry.'#text'
        }
        $items.Add([pscustomobject]@{
            time = $_.TimeCreated.ToUniversalTime().ToString('o')
            id = $_.Id
            fields = $fields
        })
    }
}
$json = ConvertTo-Json -InputObject $items.ToArray() -Depth 5 -Compress
[System.IO.File]::WriteAllText($OutputFile, $json, [System.Text.UTF8Encoding]::new($false))
