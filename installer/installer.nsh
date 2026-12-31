!include "LogicLib.nsh"

!macro customInstall
  DetailPrint "Installing Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog '"$SYSDIR\sc.exe" create HisnWindowsEngine binPath= "$INSTDIR\resources\engine\Hisn.Engine.exe" start= auto DisplayName= "Hisn Windows Protection Engine"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر تسجيل خدمة الحماية. لم يكتمل التثبيت."
    Abort
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description HisnWindowsEngine "Hisn Windows native protection engine"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure HisnWindowsEngine reset= 86400 actions= restart/5000/restart/15000/restart/30000'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
!macroend

!macro customUnInstall
  DetailPrint "Stopping Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
!macroend
