# Parse commands with PowerShell's own parser and list what is in them. Nothing is run.
$commands = [Console]::In.ReadToEnd() | ConvertFrom-Json
$rows = foreach ($command in $commands) {
    $tokens = $null; $errors = $null
    $tree = [System.Management.Automation.Language.Parser]::ParseInput($command, [ref]$tokens, [ref]$errors)
    $nodes = $tree.FindAll({ $true }, $true)
    [pscustomobject]@{
        command    = $command
        errors     = $errors.Count
        types      = @($nodes | ForEach-Object { $_.GetType().Name } | Sort-Object -Unique)
        statements = @($nodes | Where-Object { $_ -is [System.Management.Automation.Language.NamedBlockAst] } | ForEach-Object { $_.Statements.Count })
        calls      = @($nodes | Where-Object { $_ -is [System.Management.Automation.Language.CommandAst] } | ForEach-Object {
            [pscustomobject]@{
                name       = "$($_.GetCommandName())"
                parameters = @($_.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
            }
        })
        variables  = @($nodes | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] } | ForEach-Object { "$($_.VariablePath)" })
    }
}
ConvertTo-Json -InputObject @($rows) -Depth 6 -Compress
