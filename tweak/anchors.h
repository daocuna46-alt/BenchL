#pragma once
// Runtime class anchors for the il2cpp resolver.
// scripts/gen_anchors.py rewrites the strings below after dumping dump.cs.
// If a store patch renames a class, paste the new name here and rebuild.

#define PLAYER_CLASS_NS       ""
#define PLAYER_CLASS_NAME     "STExtraPlayerCharacter"

#define HEALTH_GETTERS        { "get_Health", "get_HP", "get_HPMax", "get_HealthPercent" }
#define TEAM_GETTERS          { "get_TeamID", "get_TeamNumber", "get_TeamId" }
#define NAME_GETTERS          { "get_PlayerName", "get_NickName", "get_PlayerNameInGame", "get_Name" }

#define CAMERA_NS             "UnityEngine"
#define CAMERA_CLASS_NAME     "Camera"
#define CAMERA_MAIN_METHOD    "get_main"
#define CAMERA_W2S_METHOD     "WorldToScreenPoint"

#define OBJECT_NS             "UnityEngine"
#define OBJECT_CLASS_NAME     "Object"
#define FIND_OBJECTS_METHOD   "FindObjectsOfType"
#define COMPONENT_CLASS_NAME  "Component"
#define TRANSFORM_CLASS_NAME  "Transform"
